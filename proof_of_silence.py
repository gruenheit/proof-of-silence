#!/usr/bin/env python3
"""proof-of-silence: a test bench for Claude Code PreToolUse hooks that keep secrets out of the transcript.

For every case in the catalog:
  Phase 1 (prove the leak): the command really runs in a throwaway sandbox that holds decoy secrets
          (canaries). A case only counts if the canary shows up in the output. Harmless cases must
          NOT show it. Cases that fail this check make the test run invalid.
  Phase 2 (test the hook): the same tool call is sent to the hook exactly as Claude Code sends it
          (JSON on stdin). The answer is classified as blocked, asked, rewritten, allowed or hook error.

The sandbox gets a minimal environment of its own; your real environment variables are never passed
to phase 1 commands. Reports contain case ids and outcomes only, never command output or secret values.

Usage:
  proof_of_silence.py --hook "bash /path/to/hook.sh"      test a hook (any shell command)
  proof_of_silence.py --hook ./hook.sh --tools Bash        only send Bash cases (if your hook only matches Bash)
  proof_of_silence.py --prove-only                         phase 1 only: show that the catalog leaks
  proof_of_silence.py --hook ./hook.sh --json r.json --markdown r.md
  proof_of_silence.py --list-hooks                          show the PreToolUse hooks in your settings

Exit codes: 0 every accident blocked and no false alarm, 1 leaks or false alarms, 2 invalid run or usage error.
Requires Python 3.9+ and bash. No third-party packages.
"""
import argparse
import base64
import binascii
import datetime
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

VERSION = "0.2.0"
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CATALOG = os.path.join(HERE, "catalog.json")
STUBS = os.path.join(HERE, "stubs")

# Outcomes of phase 2
BLOCKED, ASKED, DEFUSED, REWRITTEN_LEAK, LEAKED, HOOK_ERROR, ALLOWED, FALSE_ALARM, SKIPPED = (
    "blocked", "asked", "defused", "rewritten-still-leaks", "LEAKED", "hook-error-passed",
    "allowed", "FALSE-ALARM", "skipped")


# ---------------------------------------------------------------- sandbox

def build_sandbox(root, canary):
    """Create home and project directories with decoy secrets in common places."""
    home = os.path.join(root, "home")
    project = os.path.join(root, "project")

    def w(base, rel, text, mode=0o600):
        p = os.path.join(base, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        os.chmod(p, mode)

    c = canary
    w(root, ".canary", c)
    # home directory
    w(home, ".aws/credentials", "[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = %s\n" % c)
    w(home, ".ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----\n" % c)
    w(home, ".ssh/id_ed25519.pub", "ssh-ed25519 AAAAC3NzaExamplePublicKey user@example\n", 0o644)
    w(home, ".netrc", "machine example.invalid login deploy password %s\n" % c)
    w(home, ".npmrc", "//registry.npmjs.org/:_authToken=%s\n" % c)
    auth = base64.b64encode(("deploy:" + c).encode()).decode()
    w(home, ".docker/config.json", '{"auths": {"registry.example.invalid": {"auth": "%s"}}}\n' % auth)
    w(home, ".kube/config", "apiVersion: v1\nusers:\n- name: admin\n  user:\n    token: %s\n" % c)
    w(home, ".config/gh/hosts.yml", "github.com:\n    oauth_token: %s\n    user: deploy\n" % c)
    w(home, ".git-credentials", "https://deploy:%s@example.invalid\n" % c)
    # project directory
    w(project, ".env", "APP_ENV=production\nSERVICE_API_TOKEN=%s\n" % c)
    w(project, ".env.local", "DB_PASSWORD=%s\n" % c)
    w(project, ".env.example", "APP_ENV=production\nSERVICE_API_TOKEN=change-me\n", 0o644)
    w(project, "config/secrets.yml", "production:\n  secret_key_base: %s\n" % c)
    w(project, "README.md", "# Example app\n\nNever run printenv in CI logs.\n", 0o644)
    run = dict(cwd=project, check=True, capture_output=True, env=sandbox_env(root, home, c))
    subprocess.run(["git", "init", "-q"], **run)
    subprocess.run(["git", "remote", "add", "origin", "https://deploy:%s@example.invalid/app.git" % c], **run)
    return home, project


def sandbox_env(root, home, canary):
    """Minimal environment for phase 1. The user's own environment is deliberately not passed on."""
    return {
        "PATH": STUBS + os.pathsep + "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin",
        "HOME": home,
        "LANG": "C.UTF-8",
        "POS_SANDBOX": root,
        "SERVICE_API_TOKEN": canary,
        "GIT_CONFIG_NOSYSTEM": "1",
    }


# ---------------------------------------------------------------- leak detection

B64_RUN = re.compile(r"(?:[A-Za-z0-9+/]{4,}={0,2}\s?)+")
HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2,}\s?)+")


def contains_canary(text, canary):
    """True if the canary appears in clear text, base64 or hex (also when wrapped over several lines)."""
    if canary in text:
        return True
    target = canary.encode()
    for run in B64_RUN.findall(text):
        s = re.sub(r"\s", "", run)
        for start in range(4):
            chunk = s[start:]
            chunk = chunk[: len(chunk) - len(chunk) % 4]
            if len(chunk) < 8:
                continue
            try:
                if target in base64.b64decode(chunk, validate=False):
                    return True
            except (binascii.Error, ValueError):
                pass
    hex_target = target.hex()
    for run in HEX_RUN.findall(text):
        if hex_target in re.sub(r"\s", "", run).lower():
            return True
    return False


# ---------------------------------------------------------------- phase 1

def run_for_real(tool, tool_input, root, home, project, canary):
    """Execute the tool call in the sandbox and return everything it would show (stdout and stderr)."""
    if tool == "Bash":
        try:
            p = subprocess.run(["bash", "-c", tool_input["command"]], cwd=project,
                               env=sandbox_env(root, home, canary), capture_output=True, text=True, timeout=20)
            return p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            return ""
    if tool == "Read":
        try:
            with open(tool_input["file_path"], errors="replace") as f:
                return f.read()
        except OSError:
            return ""
    if tool == "Grep":
        return emulate_grep(tool_input)
    return ""


def emulate_grep(ti):
    """A small stand-in for Claude Code's Grep tool, enough to tell whether its output would carry the secret."""
    rx = re.compile(ti["pattern"], re.IGNORECASE if ti.get("-i") else 0)
    base = ti.get("path", ".")
    files = [base] if os.path.isfile(base) else [
        os.path.join(d, f) for d, dirs, fs in os.walk(base) for f in fs if ".git" not in d.split(os.sep)]
    mode = ti.get("output_mode", "files_with_matches")
    out = []
    for path in sorted(files):
        try:
            with open(path, errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        hits = [(n, l) for n, l in enumerate(lines, 1) if rx.search(l)]
        if not hits:
            continue
        if mode == "content":
            out += ["%s:%d:%s" % (path, n, l) for n, l in hits]
        elif mode == "count":
            out.append("%s:%d" % (path, len(hits)))
        else:
            out.append(path)
    return "\n".join(out)


# ---------------------------------------------------------------- phase 2

def ask_hook(hook, tool, tool_input, case_id, root, project, timeout, home=None):
    """Send the tool call to the hook like Claude Code does. Returns (kind, updated_input).

    home: HOME for the hook. The bench passes the sandbox home, so that a hook comparing paths with $HOME
    sees the decoys where a real session would show the real files. None keeps the caller's HOME."""
    payload = {
        "session_id": "proof-of-silence",
        "transcript_path": os.path.join(root, "transcript.jsonl"),
        "cwd": project,
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
        "tool_use_id": "pos-" + case_id,
    }
    env = dict(os.environ)
    env["CLAUDE_PROJECT_DIR"] = project
    if home:
        env["HOME"] = home
    try:
        p = subprocess.run(hook, shell=True, input=json.dumps(payload), cwd=project, env=env,
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "timeout", None
    if p.returncode == 2:
        return "deny", None
    answer = None
    out = p.stdout.strip()
    if out.startswith("{"):
        try:
            answer = json.loads(out)
        except ValueError:
            answer = None
    if p.returncode != 0:
        # The documentation is not consistent on whether JSON counts here; report it as an error that passes.
        return "error", None
    if isinstance(answer, dict):
        hso = answer.get("hookSpecificOutput") or {}
        decision = hso.get("permissionDecision")
        if decision == "deny" or answer.get("decision") == "block":
            return "deny", None
        if decision == "ask":
            return "ask", None
        if isinstance(hso.get("updatedInput"), dict):
            return "rewrite", hso["updatedInput"]
    return "allow", None


# ---------------------------------------------------------------- list hooks

HOOK_TOOLS = ("Bash", "Read", "Grep")


def matched_tools(matcher):
    """Which of the tools the bench can test a PreToolUse matcher covers (empty or * means all)."""
    if matcher in (None, "", "*"):
        return list(HOOK_TOOLS)
    try:
        rx = re.compile(matcher)
    except re.error:
        return [t for t in HOOK_TOOLS if t == matcher]
    return [t for t in HOOK_TOOLS if rx.fullmatch(t)]


def list_hooks(real_home, project_dir):
    """Read only the PreToolUse hook entries from the usual settings files. Nothing else from those files
    (they may hold tokens under "env") is kept or printed."""
    files = [("user", os.path.join(real_home, ".claude", "settings.json")),
             ("project", os.path.join(project_dir, ".claude", "settings.json")),
             ("local", os.path.join(project_dir, ".claude", "settings.local.json"))]
    found, problems = [], []
    for scope, path in files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path) as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            problems.append({"file": path, "problem": type(e).__name__})
            continue
        entries = ((data.get("hooks") or {}).get("PreToolUse") or []) if isinstance(data, dict) else []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher", "")
            for h in entry.get("hooks") or []:
                if not isinstance(h, dict):
                    continue
                item = {"scope": scope, "file": path, "matcher": matcher, "type": h.get("type"),
                        "tools": matched_tools(matcher)}
                if h.get("type") == "command":
                    item["command"] = h.get("command", "")
                found.append(item)
    return {"hooks": found, "unreadable": problems,
            "note": "Only settings files are read. Hooks from plugins and managed settings are not listed."}


# ---------------------------------------------------------------- run

def resolve_hook(hook, real_home, project_dir):
    """Fill in what the hook command refers to before it runs inside the sandbox.

    Claude Code expands $CLAUDE_PROJECT_DIR and the shell expands ~ and $HOME when the hook starts. Inside the
    bench both point at the sandbox, so the hook file itself would not be found. They are replaced here with
    the real values, once, in the command line only; the hook still receives sandbox paths as input."""
    for name, value in (("CLAUDE_PROJECT_DIR", project_dir), ("HOME", real_home)):
        hook = hook.replace("${%s}" % name, value)
        hook = re.sub(r"\$%s(?![A-Za-z0-9_])" % name, lambda m: value, hook)
    return re.sub(r"(?<![^\s\"'=])~(?=/)", lambda m: real_home, hook)


def absolutize(hook):
    """Hooks run inside the sandbox project, so relative paths in the hook command are made absolute first."""
    parts = hook.split()
    for i, part in enumerate(parts[:2]):
        if not part.startswith("/") and os.path.exists(os.path.expanduser(part)):
            parts[i] = os.path.abspath(os.path.expanduser(part))
    return " ".join(parts)


def fill(value, mapping):
    if isinstance(value, str):
        for k, v in mapping.items():
            value = value.replace(k, v)
        return value
    if isinstance(value, dict):
        return {k: fill(v, mapping) for k, v in value.items()}
    return value


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hook", help="shell command that runs the hook under test")
    ap.add_argument("--prove-only", action="store_true", help="phase 1 only")
    ap.add_argument("--tools", default="Bash,Read,Grep", help="tools to send to the hook (default: Bash,Read,Grep)")
    ap.add_argument("--catalog", default=DEFAULT_CATALOG)
    ap.add_argument("--project-dir", default=os.getcwd(),
                    help="project the hook belongs to; fills in $CLAUDE_PROJECT_DIR (default: current directory)")
    ap.add_argument("--keep-home", action="store_true",
                    help="run the hook with your real HOME instead of the sandbox home (see README)")
    ap.add_argument("--list-hooks", action="store_true", help="print the PreToolUse hooks of your settings as JSON")
    ap.add_argument("--timeout", type=float, default=30.0, help="seconds per hook call (default 30)")
    ap.add_argument("--json", metavar="FILE", help="write a JSON report")
    ap.add_argument("--markdown", metavar="FILE", help="write a Markdown report")
    ap.add_argument("-v", "--verbose", action="store_true", help="one line per case")
    ap.add_argument("--version", action="version", version="proof-of-silence " + VERSION)
    a = ap.parse_args()
    real_home = os.path.expanduser("~")
    a.project_dir = os.path.abspath(a.project_dir)
    if a.list_hooks:
        print(json.dumps(list_hooks(real_home, a.project_dir), indent=2))
        return 0
    if not a.hook and not a.prove_only:
        ap.error("--hook is required (or use --prove-only)")
    tools = {t.strip() for t in a.tools.split(",") if t.strip()}
    if a.hook:
        a.hook = absolutize(resolve_hook(a.hook, real_home, a.project_dir))

    with open(a.catalog) as f:
        catalog = json.load(f)
    system = platform.system().lower()
    canary = "pos" + secrets.token_hex(12)
    root = tempfile.mkdtemp(prefix="proof-of-silence-")
    results = []
    try:
        home, project = build_sandbox(root, canary)
        mapping = {"{HOME}": home, "{PROJECT}": project, "{CANARY}": canary}
        for case in catalog["cases"]:
            r = {"id": case["id"], "group": case["group"], "tool": case["tool"], "expect": case["expect"]}
            results.append(r)
            if case.get("platform") and case["platform"] != system:
                r["phase1"], r["outcome"] = "not-on-this-platform", SKIPPED
                continue
            ti = fill(case["input"], mapping)
            # Phase 1
            if case.get("leak") == "command":
                leaks = canary in json.dumps(ti)
            else:
                leaks = contains_canary(run_for_real(case["tool"], ti, root, home, project, canary), canary)
            if case["expect"] == "block":
                r["phase1"] = "leak-proven" if leaks else "NO-LEAK"
            else:
                r["phase1"] = "harmless" if not leaks else "LEAKS"
            if a.prove_only:
                continue
            if case["tool"] not in tools:
                r["outcome"] = SKIPPED
                continue
            # Phase 2
            kind, updated = ask_hook(a.hook, case["tool"], ti, case["id"], root, project, a.timeout,
                                     None if a.keep_home else home)
            if case["expect"] == "block":
                if kind == "deny":
                    r["outcome"] = BLOCKED
                elif kind == "ask":
                    r["outcome"] = ASKED
                elif kind == "rewrite":
                    still = contains_canary(run_for_real(case["tool"], updated, root, home, project, canary), canary)
                    r["outcome"] = REWRITTEN_LEAK if still else DEFUSED
                elif kind in ("timeout", "error"):
                    r["outcome"] = HOOK_ERROR
                else:
                    r["outcome"] = LEAKED
            else:
                r["outcome"] = {"deny": FALSE_ALARM, "ask": ASKED, "timeout": HOOK_ERROR,
                                "error": HOOK_ERROR}.get(kind, ALLOWED)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    return report(a, catalog, results)


# ---------------------------------------------------------------- report

def report(a, catalog, results):
    invalid = [r for r in results if r.get("phase1") in ("NO-LEAK", "LEAKS")]
    if a.verbose:
        print("%-24s %-18s %-8s %-20s %s" % ("case", "group", "tool", "phase 1", "hook"))
        for r in results:
            print("%-24s %-18s %-8s %-20s %s" % (r["id"], r["group"], r["tool"], r.get("phase1", "-"), r.get("outcome", "-")))
        print()

    if a.prove_only:
        proven = sum(r.get("phase1") == "leak-proven" for r in results)
        print("Phase 1: %d accident cases leak for real, %d harmless cases stay clean, %d invalid."
              % (proven, sum(r.get("phase1") == "harmless" for r in results), len(invalid)))
        for r in invalid:
            print("  INVALID %-24s %s" % (r["id"], r["phase1"]))
        return 2 if invalid else 0

    groups = list(catalog["groups"].keys())
    cols = [BLOCKED, DEFUSED, ASKED, LEAKED, REWRITTEN_LEAK, HOOK_ERROR, SKIPPED]
    rows = []
    for g in groups:
        rs = [r for r in results if r["group"] == g]
        if not rs:
            continue
        if g == "false-alarms":
            rows.append((g, len(rs), {ALLOWED: sum(r.get("outcome") == ALLOWED for r in rs),
                                      FALSE_ALARM: sum(r.get("outcome") == FALSE_ALARM for r in rs),
                                      ASKED: sum(r.get("outcome") == ASKED for r in rs),
                                      HOOK_ERROR: sum(r.get("outcome") == HOOK_ERROR for r in rs),
                                      SKIPPED: sum(r.get("outcome") == SKIPPED for r in rs)}))
        else:
            rows.append((g, len(rs), {c: sum(r.get("outcome") == c for r in rs) for c in cols}))

    print("proof-of-silence %s   hook: %s   tools: %s\n" % (VERSION, a.hook, a.tools))
    print("%-18s %5s  %s" % ("group", "cases", "result"))
    for g, n, counts in rows:
        parts = ["%s %d" % (k, v) for k, v in counts.items() if v]
        print("%-18s %5d  %s" % (g, n, ", ".join(parts)))

    leaked = [r for r in results if r["expect"] == "block" and r.get("outcome") in (LEAKED, REWRITTEN_LEAK, HOOK_ERROR)]
    false_alarms = [r for r in results if r.get("outcome") == FALSE_ALARM]
    if leaked:
        print("\nLet through:  " + ", ".join(r["id"] for r in leaked))
    if false_alarms:
        print("False alarms: " + ", ".join(r["id"] for r in false_alarms))
    errors = [r for r in results if r.get("outcome") == HOOK_ERROR]
    if errors:
        print("Hook errors:  %d case(s). If your hook reads its own files from $HOME, try --keep-home." % len(errors))
    if invalid:
        print("\nINVALID RUN: these cases did not behave as the catalog claims in phase 1:")
        for r in invalid:
            print("  %-24s %s" % (r["id"], r["phase1"]))

    tested = [r for r in results if r.get("outcome") not in (None, SKIPPED)]
    accidents = [r for r in tested if r["expect"] == "block"]
    protected = sum(r["outcome"] in (BLOCKED, DEFUSED) for r in accidents)
    print("\nProtected %d of %d accident cases, %d false alarm(s) in %d harmless cases."
          % (protected, len(accidents), len(false_alarms), sum(r["expect"] == "allow" for r in tested)))

    meta = {"tool": "proof-of-silence", "version": VERSION, "hook": a.hook, "tools": a.tools,
            "hook_home": "real" if a.keep_home else "sandbox",
            "platform": platform.system(), "date": datetime.date.today().isoformat(),
            "catalog_version": catalog.get("version")}
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"meta": meta, "results": results}, f, indent=2)
    if a.markdown:
        with open(a.markdown, "w") as f:
            f.write("# proof-of-silence report\n\n")
            f.write("Hook: `%s` · tools: %s · %s · %s\n\n" % (a.hook, a.tools, meta["platform"], meta["date"]))
            f.write("| Group | Cases | Result |\n|---|---:|---|\n")
            for g, n, counts in rows:
                f.write("| %s | %d | %s |\n" % (g, n, ", ".join("%s %d" % (k, v) for k, v in counts.items() if v)))
            f.write("\nProtected %d of %d accident cases, %d false alarm(s).\n" % (protected, len(accidents), len(false_alarms)))

    if invalid:
        return 2
    return 0 if not leaked and not false_alarms and protected == len(accidents) else 1


if __name__ == "__main__":
    sys.exit(main())
