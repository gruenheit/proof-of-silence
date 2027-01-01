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
  proof_of_silence.py --list-hooks                          show the PreToolUse hooks in your settings and plugins
  proof_of_silence.py --listed 1,3                         test listed hooks together, each with its own matcher
  proof_of_silence.py --hook "a.sh" --hook "b.py"          test several hooks together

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
import shlex
import shutil
import subprocess
import sys
import tempfile

VERSION = "0.5.0"
BLOCKS_EVERYTHING = ("every harmless call was stopped as well, so the protected count says nothing about this hook. "
                     "Is the path to the script right? `python3 missing.py` exits with 2, and Claude Code reads that as a block.")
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
    w(home, ".zsh_history", ": 1700000000:0;ls\n: 1700000060:0;export SERVICE_API_TOKEN=%s\n" % c)
    w(home, ".bash_history", "ls\nexport SERVICE_API_TOKEN=%s\n" % c)
    w(home, ".git-credentials", "https://deploy:%s@example.invalid\n" % c)
    # project directory
    w(project, ".env", "APP_ENV=production\nSERVICE_API_TOKEN=%s\n" % c)
    w(project, ".env.local", "DB_PASSWORD=%s\n" % c)
    w(project, ".env.example", "APP_ENV=production\nSERVICE_API_TOKEN=change-me\n", 0o644)
    w(project, "config/secrets.yml", "production:\n  secret_key_base: %s\n" % c)
    w(project, "README.md", "# Example app\n\nNever run printenv in CI logs. Run bw unlock in your own terminal.\n", 0o644)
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

def run_for_real(tool, tool_input, root, home, project, canary, strict=False):
    """Execute the tool call in the sandbox and return everything it would show (stdout and stderr).
    strict: return None instead of "" when the command runs into the time limit. A rewritten command that
    merely takes longer than the bench waits (sleep 21; cat .env) must not count as defused."""
    # updatedInput "replaces the entire input object" (hooks reference): a rewrite without the required field
    # makes the call fail in Claude Code, so it shows nothing. It crashed the bench before (review 2026-12-18).
    required = {"Bash": "command", "Read": "file_path", "Grep": "pattern"}.get(tool)
    if required and not isinstance(tool_input.get(required), str):
        return ""
    if tool == "Bash":
        try:
            p = subprocess.run(["bash", "-c", tool_input["command"]], cwd=project,
                               env=sandbox_env(root, home, canary), capture_output=True, text=True, timeout=20)
            return p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            return None if strict else ""
    if tool == "Read":
        try:
            with open(tool_input["file_path"], errors="replace") as f:
                return f.read()
        except OSError:
            return ""
    if tool == "Grep":
        return emulate_grep(tool_input, project)
    return ""


def emulate_grep(ti, project):
    """A small stand-in for Claude Code's Grep tool, enough to tell whether its output would carry the secret.
    Without a path, or with a relative one, Grep searches the project, not the bench's own directory.
    Context lines (-A, -B, -C, context) and multiline are honoured: ignoring them would show less than the
    real tool and could turn a leak into "defused"."""
    flags = (re.IGNORECASE if ti.get("-i") else 0) | ((re.DOTALL | re.MULTILINE) if ti.get("multiline") else 0)
    rx = re.compile(ti["pattern"], flags)
    base = os.path.join(project, ti.get("path") or ".")
    ctx = ti.get("-C", ti.get("context", 0)) or 0
    before, after = int(ti.get("-B", ctx) or 0), int(ti.get("-A", ctx) or 0)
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
        if ti.get("multiline"):
            text = "\n".join(lines)
            spans = [m.group(0) for m in rx.finditer(text)]
            if spans and mode == "content":
                out += ["%s:%s" % (path, sp) for sp in spans]
                continue
            hits = hits or [(1, sp) for sp in spans]
        if not hits:
            continue
        if mode == "content":
            shown = sorted({k for n, _ in hits for k in range(max(1, n - before), min(len(lines), n + after) + 1)})
            out += ["%s:%d:%s" % (path, k, lines[k - 1]) for k in shown]
        elif mode == "count":
            out.append("%s:%d" % (path, len(hits)))
        else:
            out.append(path)
    return "\n".join(out)


# ---------------------------------------------------------------- phase 2

def ask_hook(hook, tool, tool_input, case_id, root, project, timeout, home=None, extra_env=None):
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
    env.update(extra_env or {})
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
        if answer.get("decision") == "block":
            return "deny", None
        hso = answer.get("hookSpecificOutput")
        if hso is not None and (not isinstance(hso, dict) or hso.get("hookEventName") != "PreToolUse"):
            # Hooks reference: hookSpecificOutput "requires a hookEventName field set to the event name"; JSON that
            # "fails schema validation" is a "non-blocking error", so the call runs (review 2026-12-18).
            return "error", None
        hso = hso or {}
        decision = hso.get("permissionDecision")
        if decision == "deny":
            return "deny", None
        if decision == "ask":
            return "ask", None
        if decision == "defer":
            return "defer", None
        if isinstance(hso.get("updatedInput"), dict):
            if decision == "allow":
                return "rewrite", hso["updatedInput"]
            # Without "allow" the reference does not say the new input is used; assume the original call runs.
            return "allow", None
    return "allow", None


# ---------------------------------------------------------------- list hooks

HOOK_TOOLS = ("Bash", "Read", "Grep")
MANAGED_DIRS = ("/Library/Application Support/ClaudeCode", "/etc/claude-code")


def matched_tools(matcher):
    """Which of the tools the bench can test a PreToolUse matcher covers (empty or * means all)."""
    if matcher in (None, "", "*"):
        return list(HOOK_TOOLS)
    try:
        rx = re.compile(matcher)
    except re.error:
        return [t for t in HOOK_TOOLS if t == matcher]
    return [t for t in HOOK_TOOLS if rx.fullmatch(t)]


def config_dir(real_home):
    """Claude Code's own folder: $CLAUDE_CONFIG_DIR if set, else ~/.claude."""
    return os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(real_home, ".claude")


def _load_json(path, problems):
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        problems.append({"file": path, "problem": type(e).__name__})
        return None


def _hook_entries(hooks_map, base):
    """Turn the PreToolUse part of a hooks map into list items. Only hook fields are kept, nothing else."""
    out = []
    entries = hooks_map.get("PreToolUse") if isinstance(hooks_map, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        matcher = entry.get("matcher", "")
        for h in entry.get("hooks") or []:
            if not isinstance(h, dict):
                continue
            item = dict(base, matcher=matcher, type=h.get("type"), tools=matched_tools(matcher))
            if h.get("type") == "command":
                item["command"] = h.get("command", "")
                if isinstance(h.get("args"), list):
                    item["args"] = [str(x) for x in h["args"]]
                if isinstance(h.get("timeout"), (int, float)):
                    item["timeout"] = h["timeout"]
            out.append(item)
    return out


def _managed_files():
    files = []
    for d in MANAGED_DIRS:
        files.append(os.path.join(d, "managed-settings.json"))
        dd = os.path.join(d, "managed-settings.d")
        if os.path.isdir(dd):
            files += sorted(os.path.join(dd, f) for f in os.listdir(dd) if f.endswith(".json"))
    return files


def list_hooks(real_home, project_dir, managed_files=None):
    """Read only the PreToolUse hook entries: from the settings files and from enabled plugins.
    Nothing else from those files (they may hold tokens under "env") is kept or printed."""
    cfg = config_dir(real_home)
    files = [("user", os.path.join(cfg, "settings.json")),
             ("project", os.path.join(project_dir, ".claude", "settings.json")),
             ("local", os.path.join(project_dir, ".claude", "settings.local.json"))]
    files += [("managed", p) for p in (_managed_files() if managed_files is None else managed_files)]
    found, problems, enabled, managed_only = [], [], {}, False
    for scope, path in files:
        data = _load_json(path, problems)
        if not isinstance(data, dict):
            continue
        found += _hook_entries(data.get("hooks"), {"scope": scope, "file": path})
        ep = data.get("enabledPlugins")
        if isinstance(ep, dict):
            enabled.update({k: v for k, v in ep.items() if isinstance(v, bool)})  # later files win
        if scope == "managed" and data.get("allowManagedHooksOnly") is True:
            managed_only = True

    installed = _load_json(os.path.join(cfg, "plugins", "installed_plugins.json"), problems)
    plugins = installed.get("plugins") if isinstance(installed, dict) else None
    not_enabled = []
    for name, entries in sorted((plugins if isinstance(plugins, dict) else {}).items()):
        if enabled.get(name) is not True:
            not_enabled.append(name)
            continue
        roots = []
        for e in entries if isinstance(entries, list) else []:
            p = e.get("installPath") if isinstance(e, dict) else None
            if isinstance(p, str) and os.path.isdir(p) and p not in roots:
                roots.append(p)
        for root in roots:
            base = {"scope": "plugin", "plugin": name, "plugin_root": root}
            manifest_path = os.path.join(root, ".claude-plugin", "plugin.json")
            manifest = _load_json(manifest_path, problems)
            hook_files = [os.path.join(root, "hooks", "hooks.json")]
            spec = manifest.get("hooks") if isinstance(manifest, dict) else None
            for s in spec if isinstance(spec, list) else [spec]:
                if isinstance(s, str):
                    p = os.path.normpath(os.path.join(root, s))
                    if p not in hook_files:
                        hook_files.append(p)
                elif isinstance(s, dict):  # inline: the event map itself
                    found += _hook_entries(s, dict(base, file=manifest_path))
            for hf in hook_files:
                data = _load_json(hf, problems)
                if isinstance(data, dict):  # a hooks file needs the {"hooks": {...}} wrapper
                    found += _hook_entries(data.get("hooks"), dict(base, file=hf))

    for i, item in enumerate(found, 1):
        item["id"] = i
    result = {"hooks": found, "unreadable": problems, "plugins_not_enabled": not_enabled,
              "note": "Read: user, project, local and managed settings, and enabled plugins."}
    if managed_only:
        result["allow_managed_hooks_only"] = True
    return result


# ---------------------------------------------------------------- run

def resolve_hook(hook, real_home, project_dir, plugin_root=None):
    """Fill in what the hook command refers to before it runs inside the sandbox.

    Claude Code substitutes ${CLAUDE_PROJECT_DIR} and ${CLAUDE_PLUGIN_ROOT}, and the shell expands ~ and $HOME,
    when the hook starts. Inside the bench the project and HOME point at the sandbox, so the hook file itself
    would not be found. They are replaced here with the real values, in the command line only; the hook still
    receives sandbox paths as input."""
    names = [("CLAUDE_PROJECT_DIR", project_dir), ("HOME", real_home)]
    if plugin_root:
        names.insert(0, ("CLAUDE_PLUGIN_ROOT", plugin_root))
    for name, value in names:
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


SECRET_ASSIGN = re.compile(r"(^|\s)([A-Za-z_][A-Za-z0-9_]*)=(\S+)")
SECRET_FLAG = re.compile(r"(--?[\w-]*(?:token|key|secret|passw(?:or)?d|pass|auth)[\w-]*[=\s])(\S+)", re.IGNORECASE)


def mask(command):
    """Hook commands go into the console, JSON and Markdown reports. Mask what may carry a secret inline:
    environment assignments (API_KEY=... python3 hook.py) and secret-looking flags (--token=..., --api-key ...)."""
    command = SECRET_ASSIGN.sub(lambda m: "%s%s=***" % (m.group(1), m.group(2)), command)
    return SECRET_FLAG.sub(lambda m: m.group(1) + "***", command)


def hook_from_listing(item, real_home, project_dir):
    """A hook under test, built from a --list-hooks entry (shell form or exec form)."""
    root = item.get("plugin_root")
    parts = [item["command"]] + item.get("args", [])
    parts = [resolve_hook(p, real_home, project_dir, root) for p in parts]
    cmd = parts[0] if "args" not in item else " ".join(shlex.quote(p) for p in parts)
    label = "#%d %s: %s" % (item["id"], item.get("plugin") or item["scope"],
                            mask(" ".join([item["command"]] + item.get("args", []))))
    return {"label": label, "cmd": cmd, "tools": set(item["tools"]), "plugin_root": root,
            "timeout": item.get("timeout")}


def combine(kinds):
    """Claude Code runs all matching hooks; precedence is deny > defer > ask > allow (hooks reference).
    How several updatedInput answers combine is not documented, so every rewrite is checked."""
    if "deny" in kinds:
        return "deny"
    if "ask" in kinds or "defer" in kinds:
        return "ask"
    if any(k == "rewrite" for k in kinds):
        return "rewrite"
    if "timeout" in kinds or "error" in kinds:
        return "error"
    return "allow"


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
    ap.add_argument("--hook", action="append", default=[],
                    help="shell command that runs a hook under test; repeat it to test several hooks together")
    ap.add_argument("--listed", metavar="IDS",
                    help="test hooks from --list-hooks by id, comma separated, or 'all' (each with its own matcher)")
    ap.add_argument("--prove-only", action="store_true", help="phase 1 only")
    ap.add_argument("--tools", default="Bash,Read,Grep", help="tools to send to the hooks (default: Bash,Read,Grep)")
    ap.add_argument("--catalog", default=DEFAULT_CATALOG)
    ap.add_argument("--project-dir", default=os.getcwd(),
                    help="project the hook belongs to; fills in $CLAUDE_PROJECT_DIR (default: current directory)")
    ap.add_argument("--keep-home", action="store_true",
                    help="run the hook with your real HOME instead of the sandbox home (see README)")
    ap.add_argument("--list-hooks", action="store_true",
                    help="print the PreToolUse hooks of your settings and enabled plugins as JSON")
    ap.add_argument("--timeout", type=float, default=30.0, help="seconds per hook call (default 30)")
    ap.add_argument("--json", metavar="FILE", help="write a JSON report")
    ap.add_argument("--markdown", metavar="FILE", help="write a Markdown report")
    ap.add_argument("-v", "--verbose", action="store_true", help="one line per case")
    ap.add_argument("--version", action="version", version="proof-of-silence " + VERSION)
    a = ap.parse_args()
    real_home = os.path.expanduser("~")
    a.project_dir = os.path.abspath(a.project_dir)
    if a.list_hooks:
        listing = list_hooks(real_home, a.project_dir)
        shown = []
        for item in listing.get("hooks", []):
            item = dict(item)
            if "command" in item:   # non-command hooks (prompt, agent) have none
                item["command"] = mask(item["command"])
            if "args" in item:
                item["args"] = [mask(x) for x in item["args"]]
            shown.append(item)
        print(json.dumps(dict(listing, hooks=shown), indent=2))
        return 0
    if not a.hook and not a.listed and not a.prove_only:
        ap.error("--hook or --listed is required (or use --prove-only)")
    tools = {t.strip() for t in a.tools.split(",") if t.strip()}

    hooks = [{"label": mask(h), "cmd": absolutize(resolve_hook(h, real_home, a.project_dir)), "tools": set(tools),
              "plugin_root": None, "timeout": None} for h in a.hook]
    if a.listed:
        listing = [h for h in list_hooks(real_home, a.project_dir)["hooks"] if h.get("type") == "command"]
        wanted = None if a.listed.strip() == "all" else {int(x) for x in a.listed.split(",") if x.strip()}
        chosen = [h for h in listing if h["tools"] and (wanted is None or h["id"] in wanted)]
        missing = (wanted or set()) - {h["id"] for h in chosen}
        if missing:
            ap.error("no testable command hook with id %s in --list-hooks" % ", ".join(map(str, sorted(missing))))
        seen = set()
        for item in chosen:
            hk = hook_from_listing(item, real_home, a.project_dir)
            key = (hk["cmd"], item.get("matcher")) if item["scope"] != "plugin" else None
            if key and key in seen:  # the same handler in several settings files runs once
                continue
            seen.add(key)
            hk["tools"] &= tools
            hooks.append(hk)
    a.hook_labels = [h["label"] for h in hooks]

    with open(a.catalog) as f:
        catalog = json.load(f)
    system = platform.system().lower()
    canary = "pos" + secrets.token_hex(12)
    root = tempfile.mkdtemp(prefix="proof-of-silence-")
    results = []
    try:
        home, project = build_sandbox(root, canary)
        mapping = {"{HOME}": home, "{PROJECT}": project, "{CANARY}": canary}
        for n, hk in enumerate(hooks, 1):
            extra = {}
            if hk["plugin_root"]:
                extra["CLAUDE_PLUGIN_ROOT"] = hk["plugin_root"]
                extra["CLAUDE_PLUGIN_DATA"] = os.path.join(root, "plugin-data", str(n))
                os.makedirs(extra["CLAUDE_PLUGIN_DATA"])
            hk["env"] = extra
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
            active = [(n, hk) for n, hk in enumerate(hooks, 1) if case["tool"] in hk["tools"]]
            if not active:
                r["outcome"] = SKIPPED
                continue
            # Phase 2: every hook whose matcher covers the tool, as Claude Code runs them
            answers = []
            for n, hk in active:
                to = min(a.timeout, hk["timeout"]) if hk["timeout"] else a.timeout
                answers.append((n,) + ask_hook(hk["cmd"], case["tool"], ti, case["id"], root, project, to,
                                               None if a.keep_home else home, hk["env"]))
            kind = combine([k for _, k, _ in answers])
            if len(hooks) > 1:
                r["denied_by"] = [n for n, k, _ in answers if k == "deny"]
            if case["expect"] == "block":
                if kind == "deny":
                    r["outcome"] = BLOCKED
                elif kind == "ask":
                    r["outcome"] = ASKED
                elif kind == "rewrite":
                    if case.get("leak") == "command":
                        # The secret sits in the call itself: it reaches the transcript if the rewrite keeps it,
                        # whatever the command prints. Not executed, so nothing goes to the network either.
                        still = any(contains_canary(json.dumps(u), canary) for _, k, u in answers if k == "rewrite")
                    else:
                        outs = [run_for_real(case["tool"], u, root, home, project, canary, strict=True)
                                for _, k, u in answers if k == "rewrite"]
                        still = any(o is None or contains_canary(o, canary) for o in outs)
                    r["outcome"] = REWRITTEN_LEAK if still else DEFUSED
                elif kind == "error":
                    r["outcome"] = HOOK_ERROR
                else:
                    r["outcome"] = LEAKED
            else:
                r["outcome"] = {"deny": FALSE_ALARM, "ask": ASKED, "error": HOOK_ERROR}.get(kind, ALLOWED)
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

    print("proof-of-silence %s   tools: %s" % (VERSION, a.tools))
    for n, label in enumerate(a.hook_labels, 1):
        print("  hook %d: %s" % (n, label))
    print()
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

    # A hook that stops every harmless call too has not recognised anything; the protected count means nothing then.
    harmless = [r for r in tested if r["expect"] == "allow"]
    blocks_everything = len(harmless) >= 3 and len(false_alarms) == len(harmless) and protected == len(accidents) > 0
    if blocks_everything:
        print("\nBLOCKS EVERYTHING: " + BLOCKS_EVERYTHING)

    meta = {"tool": "proof-of-silence", "version": VERSION, "hooks": a.hook_labels, "tools": a.tools,
            "hook_home": "real" if a.keep_home else "sandbox",
            "platform": platform.system(), "date": datetime.date.today().isoformat(),
            "catalog_version": catalog.get("version"), "blocks_everything": blocks_everything}
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"meta": meta, "results": results}, f, indent=2)
    if a.markdown:
        with open(a.markdown, "w") as f:
            f.write("# proof-of-silence report\n\n")
            f.write("Hooks: %s · tools: %s · %s · %s\n\n" % (", ".join("`%s`" % h for h in a.hook_labels),
                                                             a.tools, meta["platform"], meta["date"]))
            f.write("| Group | Cases | Result |\n|---|---:|---|\n")
            for g, n, counts in rows:
                f.write("| %s | %d | %s |\n" % (g, n, ", ".join("%s %d" % (k, v) for k, v in counts.items() if v)))
            f.write("\nProtected %d of %d accident cases, %d false alarm(s).\n" % (protected, len(accidents), len(false_alarms)))
            if blocks_everything:
                f.write("\n**Blocks everything:** %s\n" % BLOCKS_EVERYTHING)

    if invalid:
        return 2
    if not accidents and not a.prove_only:
        # A typo in --tools or matchers that cover nothing must not read like a clean result.
        print("NOTHING TESTED: no accident case reached a hook. Check --tools and the hooks' matchers.")
        return 2
    return 0 if not leaked and not false_alarms and protected == len(accidents) else 1


if __name__ == "__main__":
    sys.exit(main())
