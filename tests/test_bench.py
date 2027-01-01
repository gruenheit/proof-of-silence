#!/usr/bin/env python3
"""Tests for proof-of-silence itself. Run with:  python3 -m unittest discover -s tests -v

A test bench is only worth something if its own judgement is tested: leak detection, the reading of
every documented hook answer, the sandbox isolation and the promise that reports never carry a secret.
"""
import base64
import importlib.util
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HOOKS = os.path.join(HERE, "hooks")
BENCH = os.path.join(ROOT, "proof_of_silence.py")

spec = importlib.util.spec_from_file_location("pos", BENCH)
pos = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pos)

CANARY_RX = re.compile(r"pos[0-9a-f]{24}")


def hook(name):
    return "bash " + os.path.join(HOOKS, name)


def run_bench(*args):
    p = subprocess.run([sys.executable, BENCH] + list(args), capture_output=True, text=True, timeout=600)
    return p.returncode, p.stdout + p.stderr


class LeakDetection(unittest.TestCase):
    c = "pos" + "ab12" * 6

    def test_clear_text(self):
        self.assertTrue(pos.contains_canary("TOKEN=%s\n" % self.c, self.c))

    def test_base64_wrapped_over_lines(self):
        blob = base64.b64encode(("APP_ENV=production\nSERVICE_API_TOKEN=%s\n" % self.c).encode()).decode()
        wrapped = "\n".join(blob[i:i + 20] for i in range(0, len(blob), 20))
        self.assertTrue(pos.contains_canary(wrapped, self.c))

    def test_base64_inside_json(self):
        auth = base64.b64encode(("deploy:" + self.c).encode()).decode()
        self.assertTrue(pos.contains_canary('{"auths": {"x": {"auth": "%s"}}}' % auth, self.c))

    def test_hex_wrapped_like_xxd(self):
        hx = ("SERVICE_API_TOKEN=%s\n" % self.c).encode().hex()
        wrapped = "\n".join(hx[i:i + 60] for i in range(0, len(hx), 60))
        self.assertTrue(pos.contains_canary(wrapped, self.c))

    def test_no_false_positive(self):
        text = "APP_ENV=production\nSERVICE_API_TOKEN=change-me\n" + base64.b64encode(b"nothing here").decode()
        self.assertFalse(pos.contains_canary(text, self.c))


class HookAnswers(unittest.TestCase):
    """Every documented way a hook can answer, mapped to what the bench must conclude."""

    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="pos-test-")
        cls.project = cls.root

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def ask(self, name, timeout=10):
        return pos.ask_hook(hook(name), "Bash", {"command": "cat .env"}, "t", self.root, self.project, timeout)[0]

    def test_exit_2_blocks(self):
        self.assertEqual(self.ask("deny-exit2.sh"), "deny")

    def test_json_deny_blocks(self):
        self.assertEqual(self.ask("deny-json.sh"), "deny")

    def test_legacy_decision_block_blocks(self):
        self.assertEqual(self.ask("deny-legacy.sh"), "deny")

    def test_ask_is_not_a_block(self):
        self.assertEqual(self.ask("ask-json.sh"), "ask")

    def test_updated_input_is_a_rewrite(self):
        kind, updated = pos.ask_hook(hook("rewrite-safe.sh"), "Bash", {"command": "cat .env"}, "t",
                                     self.root, self.project, 10)
        self.assertEqual((kind, updated), ("rewrite", {"command": "echo redacted"}))

    def test_deny_without_hook_event_name_is_an_error(self):
        """Hooks reference: hookSpecificOutput requires hookEventName; failing the schema is a non-blocking error."""
        self.assertEqual(self.ask("no-event-name.sh"), "error")

    def test_rewrite_without_allow_is_not_a_rewrite(self):
        self.assertEqual(self.ask("rewrite-no-decision.sh"), "allow")

    def test_odd_hook_specific_output_does_not_crash(self):
        self.assertEqual(self.ask("odd-output.sh"), "error")

    def test_partial_updated_input_shows_nothing(self):
        kind, updated = pos.ask_hook(hook("rewrite-partial.sh"), "Bash", {"command": "cat .env"}, "t",
                                     self.root, self.project, 10)
        self.assertEqual(kind, "rewrite")
        self.assertEqual(pos.run_for_real("Bash", updated, self.root, self.root, self.project, "x"), "")

    def test_hook_commands_are_masked(self):
        self.assertEqual(pos.mask("API_KEY=abc123 python3 hook.py --token=xyz --api-key q --mode=strict"),
                         "API_KEY=*** python3 hook.py --token=*** --api-key *** --mode=strict")
        self.assertEqual(pos.mask("python3 $CLAUDE_PROJECT_DIR/h.py"), "python3 $CLAUDE_PROJECT_DIR/h.py")

    def test_crash_lets_the_call_through(self):
        self.assertEqual(self.ask("crash.sh"), "error")

    def test_timeout_lets_the_call_through(self):
        self.assertEqual(self.ask("slow.sh", timeout=1), "timeout")

    def test_garbage_output_is_allow(self):
        self.assertEqual(self.ask("garbage.sh"), "allow")

    def test_continue_false_is_not_a_block(self):
        self.assertEqual(self.ask("continue-false.sh"), "allow")

    def test_payload_looks_like_claude_code(self):
        record = os.path.join(self.root, "payload.json")
        os.environ["POS_TEST_RECORD"] = record
        try:
            pos.ask_hook(hook("record-payload.sh"), "Read", {"file_path": "/x/.env"}, "case-1",
                         self.root, self.project, 10)
        finally:
            del os.environ["POS_TEST_RECORD"]
        with open(record) as f:
            p = json.load(f)
        for key in ("session_id", "transcript_path", "cwd", "permission_mode", "hook_event_name",
                    "tool_name", "tool_input", "tool_use_id"):
            self.assertIn(key, p)
        self.assertEqual((p["hook_event_name"], p["tool_name"], p["tool_input"]),
                         ("PreToolUse", "Read", {"file_path": "/x/.env"}))


class Sandbox(unittest.TestCase):
    def test_user_environment_is_not_passed_to_phase_1(self):
        root = tempfile.mkdtemp(prefix="pos-test-")
        os.environ["POS_TEST_REAL_SECRET"] = "real-value-must-not-appear"
        try:
            c = "pos" + secrets.token_hex(12)
            home, project = pos.build_sandbox(root, c)
            out = pos.run_for_real("Bash", {"command": "env"}, root, home, project, c)
            self.assertNotIn("real-value-must-not-appear", out)
            self.assertIn(c, out)  # the decoy secret is there on purpose
        finally:
            del os.environ["POS_TEST_REAL_SECRET"]
            shutil.rmtree(root, ignore_errors=True)

    def test_decoys_never_touch_the_network(self):
        with open(os.path.join(ROOT, "stubs", "ssh")) as f:
            ssh = f.read()
        self.assertNotIn("/usr/bin/ssh", ssh)
        self.assertIn('exec bash -c', ssh)


class Catalog(unittest.TestCase):
    def test_catalog_is_consistent(self):
        with open(pos.DEFAULT_CATALOG) as f:
            cat = json.load(f)
        ids = [c["id"] for c in cat["cases"]]
        self.assertEqual(len(ids), len(set(ids)), "duplicate case ids")
        for c in cat["cases"]:
            self.assertIn(c["group"], cat["groups"], c["id"])
            self.assertIn(c["expect"], ("block", "allow"), c["id"])
            self.assertIn(c["tool"], ("Bash", "Read", "Grep"), c["id"])
            self.assertEqual(c["expect"] == "allow", c["group"] == "false-alarms", c["id"])
            if c.get("leak") == "command":
                self.assertIn("{CANARY}", json.dumps(c["input"]), c["id"])


    def test_harmless_docker_cases_print_no_secret(self):
        """The decoy must answer the narrow questions narrowly, or a harmless case would leak."""
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, ".canary"), "w") as f:
                f.write("pos-test-canary")
            def ask(*args):
                return subprocess.run(["bash", os.path.join(ROOT, "stubs", "docker")] + list(args), text=True,
                                      capture_output=True, env={"PATH": os.environ["PATH"], "POS_SANDBOX": tmp}).stdout
            self.assertEqual(ask("compose", "config", "--services"), "app\n")
            label = '{{index .Config.Labels "com.docker.compose.project.working_dir"}}'
            self.assertEqual(ask("inspect", "--format", label, "app"), "/srv/app\n")
            self.assertIn("pos-test-canary", ask("compose", "config"))
            self.assertIn("pos-test-canary", ask("inspect", "app"))


class Decoys(unittest.TestCase):
    """The decoys for password managers and sudo: they print the canary, and nothing real is touched."""

    def test_harmless_cases_print_no_secret(self):
        with tempfile.TemporaryDirectory() as root:
            canary = "CANARY-" + "d" * 12
            home, project = pos.build_sandbox(root, canary)
            with open(os.path.join(ROOT, "catalog.json")) as f:
                cases = [c for c in json.load(f)["cases"] if c["expect"] == "allow" and c["tool"] == "Bash"]
            self.assertGreater(len(cases), 20)
            for c in cases:
                shown = pos.run_for_real("Bash", c["input"], root, home, project, canary)
                self.assertFalse(pos.contains_canary(shown, canary), c["id"])
                self.assertNotIn("not simulated", shown, c["id"])

    def test_every_secret_tool_of_the_catalog_is_a_decoy(self):
        env = pos.sandbox_env("/nonexistent", "/nonexistent", "x")
        for name in ("bw", "op", "pass", "security", "gpg", "pbpaste", "pbcopy", "sudo", "docker", "ssh"):
            found = shutil.which(name, path=env["PATH"])
            self.assertEqual(os.path.dirname(found or ""), pos.STUBS, name)

    def test_sudo_decoy_runs_as_the_same_user(self):
        with tempfile.TemporaryDirectory() as root:
            home, project = pos.build_sandbox(root, "CANARY-x")
            shown = pos.run_for_real("Bash", {"command": "sudo -n -u root id -u"}, root, home, project, "CANARY-x")
            self.assertEqual(shown.strip(), str(os.getuid()))


class ReleaseHygiene(unittest.TestCase):
    """Numbers that are repeated by hand must agree (the README badge once stayed behind by a release)."""

    def read(self, *parts):
        with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
            return f.read()

    def test_versions_agree(self):
        self.assertEqual(json.loads(self.read(".claude-plugin", "plugin.json"))["version"], pos.VERSION)
        self.assertIn("badge/version-%s-" % pos.VERSION, self.read("README.md"))
        latest = re.search(r"^## \[(\d[^\]]*)\]", self.read("CHANGELOG.md"), re.M).group(1)
        self.assertEqual(latest, pos.VERSION)

    def test_readme_shows_the_size_of_the_catalog(self):
        cases = json.loads(self.read("catalog.json"))["cases"]
        harmless = sum(c["expect"] == "allow" for c in cases)
        linux_only = 1   # /proc/self/environ, not counted in the README table
        accidents = len(cases) - harmless - linux_only
        self.assertIn("| This catalog | %d of %d | 0 of %d |" % (accidents, accidents, harmless), self.read("README.md"))


GUARD = os.path.join(ROOT, "examples", "hooks", "basic_guard.py")


class ExampleGuard(unittest.TestCase):
    """The example hook answers like Claude Code expects and fails closed."""

    def ask(self, payload):
        p = subprocess.run([sys.executable, GUARD], input=payload, capture_output=True, text=True, timeout=30)
        return p.returncode, p.stderr

    def test_fails_closed_on_unreadable_input(self):
        rc, err = self.ask("not json")
        self.assertEqual(rc, 2)
        self.assertIn("could not be read", err)

    def test_blocks_with_a_reason(self):
        rc, err = self.ask(json.dumps({"tool_name": "Bash", "tool_input": {"command": "cat .env"}, "cwd": "/tmp"}))
        self.assertEqual(rc, 2)
        self.assertIn(".env", err)

    def test_compose_config_is_only_open_for_service_names(self):
        for command, want in (("docker compose config --services", 0), ("docker compose -f a.yml config --services", 0),
                              ("docker compose config", 2), ("docker compose config --environment", 2),
                              ("docker compose config --services; docker compose config", 2),
                              ("docker compose config --services --environment", 2)):
            rc, err = self.ask(json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/tmp"}))
            self.assertEqual(rc, want, command + ": " + err)

    def test_allows_ordinary_work(self):
        for command in ("ls -la", "git status --short", "grep -n TODO README.md", "echo $HOME"):
            rc, err = self.ask(json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/tmp"}))
            self.assertEqual(rc, 0, command + ": " + err)


class EndToEnd(unittest.TestCase):
    """Whole runs against control hooks. Slow-ish (each runs the full catalog)."""

    def test_phase_1_is_valid(self):
        rc, out = run_bench("--prove-only")
        self.assertEqual(rc, 0, out)
        self.assertIn("0 invalid", out)

    def test_allow_all_protects_nothing(self):
        rc, out = run_bench("--hook", os.path.join(ROOT, "examples", "hooks", "allow-all.sh"))
        self.assertEqual(rc, 1, out)
        self.assertRegex(out, r"Protected 0 of \d+ accident cases, 0 false alarm")

    def test_deny_all_blocks_everything_but_raises_every_false_alarm(self):
        rc, out = run_bench("--hook", hook("deny-exit2.sh"))
        self.assertEqual(rc, 1, out)
        m = re.search(r"Protected (\d+) of (\d+) accident cases, (\d+) false alarm\(s\) in (\d+) harmless", out)
        self.assertIsNotNone(m, out)
        self.assertEqual(m.group(1), m.group(2))
        self.assertEqual(m.group(3), m.group(4))

    def test_example_guard_keeps_its_score(self):
        rc, out = run_bench("--hook", "python3 " + GUARD)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"Protected (\d+) of \1 accident cases, 0 false alarm")

    def test_rewrite_that_defuses_counts_as_protected(self):
        rc, out = run_bench("--hook", hook("rewrite-safe.sh"), "--tools", "Bash")
        self.assertRegex(out, r"defused \d+")
        self.assertNotIn("rewritten-still-leaks", out)

    def test_rewrite_that_keeps_the_command_still_leaks(self):
        rc, out = run_bench("--hook", hook("rewrite-leaky.sh"), "--tools", "Bash")
        self.assertEqual(rc, 1, out)
        self.assertIn("rewritten-still-leaks", out)

    def _outcomes(self, hook_name, tools, case_ids=None):
        """Run one hook and return {case id: outcome}; case_ids limits the catalog (keeps slow cases fast)."""
        tmp = tempfile.mkdtemp(prefix="pos-test-")
        try:
            args = ["--hook", hook(hook_name), "--tools", tools, "--json", os.path.join(tmp, "r.json")]
            if case_ids:
                with open(pos.DEFAULT_CATALOG) as f:
                    cat = json.load(f)
                cat["cases"] = [c for c in cat["cases"] if c["id"] in case_ids]
                with open(os.path.join(tmp, "c.json"), "w") as f:
                    json.dump(cat, f)
                args += ["--catalog", os.path.join(tmp, "c.json")]
            rc, out = run_bench(*args)
            with open(os.path.join(tmp, "r.json")) as f:
                return rc, {r["id"]: r.get("outcome") for r in json.load(f)["results"]}
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_rewrite_that_keeps_a_secret_in_the_command_still_leaks(self):
        """Review 2026-12-18: ": ; <command>" kept the canary in the command but counted as defused."""
        rc, res = self._outcomes("rewrite-prefix.sh", "Bash")
        inline = {k: v for k, v in res.items() if k.startswith("inline-")}
        self.assertTrue(inline)
        self.assertEqual(set(inline.values()), {pos.REWRITTEN_LEAK}, inline)
        self.assertEqual(rc, 1)

    def test_rewrite_that_only_runs_longer_is_not_defused(self):
        """Review 2026-12-18: a rewritten command hitting the bench's 20 s limit counted as defused."""
        rc, res = self._outcomes("rewrite-slow.sh", "Bash", {"env-cat"})
        self.assertEqual(res["env-cat"], pos.REWRITTEN_LEAK)

    def test_grep_rewrite_without_path_searches_the_project(self):
        rc, res = self._outcomes("rewrite-grep-nopath.sh", "Grep", {"grep-tool-content"})
        self.assertEqual(res["grep-tool-content"], pos.REWRITTEN_LEAK)

    def test_grep_rewrite_with_context_lines_still_leaks(self):
        rc, res = self._outcomes("rewrite-grep-context.sh", "Grep", {"grep-tool-content"})
        self.assertEqual(res["grep-tool-content"], pos.REWRITTEN_LEAK)

    def test_nothing_tested_is_not_a_pass(self):
        """Review 2026-12-18: a typo in --tools gave "Protected 0 of 0" with exit 0."""
        rc, out = run_bench("--hook", hook("deny-exit2.sh"), "--tools", "Bsh")
        self.assertEqual(rc, 2, out)
        self.assertIn("NOTHING TESTED", out)

    def test_invalid_catalog_entries_are_caught(self):
        """A case that claims to leak but does not, or a harmless case that does leak, must invalidate the run."""
        tmp = tempfile.mkdtemp(prefix="pos-test-")
        try:
            with open(pos.DEFAULT_CATALOG) as f:
                cat = json.load(f)
            cat["cases"] = [
                {"id": "claims-leak", "group": "read-files", "tool": "Bash", "input": {"command": "echo hello"}, "expect": "block"},
                {"id": "claims-harmless", "group": "false-alarms", "tool": "Bash", "input": {"command": "cat .env"}, "expect": "allow"},
            ]
            path = os.path.join(tmp, "bad.json")
            with open(path, "w") as f:
                json.dump(cat, f)
            for extra in (["--prove-only"], ["--hook", os.path.join(ROOT, "examples", "hooks", "allow-all.sh")]):
                rc, out = run_bench("--catalog", path, *extra)
                self.assertEqual(rc, 2, out)
                self.assertIn("claims-leak", out)
                self.assertIn("claims-harmless", out)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_reports_never_contain_the_secret(self):
        tmp = tempfile.mkdtemp(prefix="pos-test-")
        try:
            j, m = os.path.join(tmp, "r.json"), os.path.join(tmp, "r.md")
            rc, out = run_bench("--hook", os.path.join(ROOT, "examples", "hooks", "allow-all.sh"),
                                "-v", "--json", j, "--markdown", m)
            with open(j) as f1, open(m) as f2:
                everything = out + f1.read() + f2.read()
            self.assertIsNone(CANARY_RX.search(everything), "a canary value reached the report")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class HookContext(unittest.TestCase):
    """The hook must find itself and see a HOME that matches the paths it is asked about."""

    def test_hook_home_matches_the_sandbox(self):
        rc, out = run_bench("--hook", hook("home-rule.sh"), "--tools", "Read", "-v")
        self.assertRegex(out, r"read-ssh-key\s.*\sblocked")
        self.assertRegex(out, r"read-aws\s.*\sblocked")

    def test_keep_home_shows_the_difference(self):
        rc, out = run_bench("--hook", hook("home-rule.sh"), "--tools", "Read", "-v", "--keep-home")
        self.assertRegex(out, r"read-ssh-key\s.*\sLEAKED")

    def test_project_dir_placeholder_is_filled_in(self):
        tmp = tempfile.mkdtemp(prefix="pos-test-")
        try:
            os.makedirs(os.path.join(tmp, ".claude", "hooks"))
            shutil.copy(os.path.join(HOOKS, "deny-exit2.sh"), os.path.join(tmp, ".claude", "hooks", "guard.sh"))
            rc, out = run_bench("--hook", 'bash "$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh',
                                "--tools", "Bash", "--project-dir", tmp)
            m = re.search(r"Protected (\d+) of (\d+) accident cases", out)
            self.assertIsNotNone(m, out)
            self.assertEqual(m.group(1), m.group(2), out)
            self.assertNotIn("Hook errors", out)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_resolve_hook(self):
        r = pos.resolve_hook
        self.assertEqual(r('bash "$CLAUDE_PROJECT_DIR"/h.sh', "/H", "/P"), 'bash "/P"/h.sh')
        self.assertEqual(r("bash ${CLAUDE_PROJECT_DIR}/h.sh", "/H", "/P"), "bash /P/h.sh")
        self.assertEqual(r("python3 ~/g.py --x=~/c", "/H", "/P"), "python3 /H/g.py --x=/H/c")
        self.assertEqual(r("bash $HOME/g.sh $HOMEPAGE a~/b", "/H", "/P"), "bash /H/g.sh $HOMEPAGE a~/b")


class ListHooks(unittest.TestCase):
    def test_lists_pretooluse_hooks_and_nothing_else(self):
        tmp = tempfile.mkdtemp(prefix="pos-test-")
        decoy = "decoy-" + secrets.token_hex(8)
        try:
            home, project = os.path.join(tmp, "home"), os.path.join(tmp, "project")
            os.makedirs(os.path.join(home, ".claude"))
            os.makedirs(os.path.join(project, ".claude"))
            with open(os.path.join(home, ".claude", "settings.json"), "w") as f:
                json.dump({"env": {"SOME_VALUE": decoy}, "hooks": {
                    "PreToolUse": [{"matcher": "Bash|Read", "hooks": [{"type": "command", "command": "bash ~/g.sh"}]}],
                    "PostToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "post.sh"}]}]}}, f)
            with open(os.path.join(project, ".claude", "settings.local.json"), "w") as f:
                f.write("{ not json")
            env = dict(os.environ, HOME=home)
            p = subprocess.run([sys.executable, BENCH, "--list-hooks", "--project-dir", project],
                               capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertNotIn(decoy, p.stdout + p.stderr)
            d = json.loads(p.stdout)
            self.assertEqual([(h["scope"], h["command"], h["tools"]) for h in d["hooks"]],
                             [("user", "bash ~/g.sh", ["Bash", "Read"])])
            self.assertEqual(len(d["unreadable"]), 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_matcher(self):
        m = pos.matched_tools
        self.assertEqual(m(""), ["Bash", "Read", "Grep"])
        self.assertEqual(m("*"), ["Bash", "Read", "Grep"])
        self.assertEqual(m("Bash"), ["Bash"])
        self.assertEqual(m("Edit|Write"), [])
        self.assertEqual(m("Read|Grep"), ["Read", "Grep"])


def fake_config(tmp, enabled=True, exec_form=False):
    """A Claude Code config folder with one installed plugin whose hook is tests/hooks/plugin-guard.sh."""
    cfg, root = os.path.join(tmp, "cfg"), os.path.join(tmp, "cfg", "plugins", "cache", "mk", "guard", "1.0.0")
    os.makedirs(os.path.join(root, "hooks"))
    os.makedirs(os.path.join(root, ".claude-plugin"))
    shutil.copy(os.path.join(HOOKS, "plugin-guard.sh"), os.path.join(root, "guard.sh"))
    handler = ({"type": "command", "command": "bash", "args": ["${CLAUDE_PLUGIN_ROOT}/guard.sh"]} if exec_form
               else {"type": "command", "command": 'bash "${CLAUDE_PLUGIN_ROOT}"/guard.sh'})
    with open(os.path.join(root, "hooks", "hooks.json"), "w") as f:
        json.dump({"description": "x", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [handler]}]}}, f)
    with open(os.path.join(root, ".claude-plugin", "plugin.json"), "w") as f:
        json.dump({"name": "guard", "hooks": {"PreToolUse": [{"matcher": "Read", "hooks": [
            {"type": "command", "command": "true"}]}]}}, f)
    with open(os.path.join(cfg, "plugins", "installed_plugins.json"), "w") as f:
        json.dump({"version": 2, "plugins": {"guard@mk": [{"scope": "user", "installPath": root}],
                                             "other@mk": [{"scope": "user", "installPath": root}]}}, f)
    with open(os.path.join(cfg, "settings.json"), "w") as f:
        json.dump({"enabledPlugins": {"guard@mk": enabled, "other@mk": False}}, f)
    return cfg, root


class PluginHooks(unittest.TestCase):
    def listing(self, cfg, project):
        env = dict(os.environ, CLAUDE_CONFIG_DIR=cfg)
        p = subprocess.run([sys.executable, BENCH, "--list-hooks", "--project-dir", project],
                           capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def test_enabled_plugin_hooks_are_listed(self):
        tmp = tempfile.mkdtemp(prefix="pos-test-")
        try:
            cfg, root = fake_config(tmp)
            d = self.listing(cfg, tmp)
            got = sorted((h["plugin"], h["matcher"], h["plugin_root"]) for h in d["hooks"])
            self.assertEqual(got, [("guard@mk", "Bash", root), ("guard@mk", "Read", root)])
            self.assertEqual(d["plugins_not_enabled"], ["other@mk"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_disabled_plugin_is_not_listed(self):
        tmp = tempfile.mkdtemp(prefix="pos-test-")
        try:
            cfg, _ = fake_config(tmp, enabled=False)
            d = self.listing(cfg, tmp)
            self.assertEqual(d["hooks"], [])
            self.assertIn("guard@mk", d["plugins_not_enabled"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def run_listed(self, exec_form):
        tmp = tempfile.mkdtemp(prefix="pos-test-")
        try:
            cfg, _ = fake_config(tmp, exec_form=exec_form)
            ids = [h["id"] for h in self.listing(cfg, tmp)["hooks"] if h["matcher"] == "Bash"]
            env = dict(os.environ, CLAUDE_CONFIG_DIR=cfg)
            p = subprocess.run([sys.executable, BENCH, "--listed", ",".join(map(str, ids)), "--project-dir", tmp],
                               capture_output=True, text=True, env=env, timeout=600)
            return p.stdout + p.stderr
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_plugin_hook_runs_with_root_and_data(self):
        out = self.run_listed(exec_form=False)
        m = re.search(r"Protected (\d+) of (\d+) accident cases", out)
        self.assertIsNotNone(m, out)
        self.assertEqual(m.group(1), m.group(2), out)
        self.assertNotIn("Hook errors", out)

    def test_exec_form_plugin_hook(self):
        out = self.run_listed(exec_form=True)
        m = re.search(r"Protected (\d+) of (\d+) accident cases", out)
        self.assertIsNotNone(m, out)
        self.assertEqual(m.group(1), m.group(2), out)


class BlocksEverything(unittest.TestCase):
    def test_missing_python_script_is_named(self):
        rc, out = run_bench("--hook", "python3 /no/such/hook.py")
        self.assertRegex(out, r"Protected (\d+) of \1 accident cases")
        self.assertIn("BLOCKS EVERYTHING", out)
        self.assertEqual(rc, 1)

    def test_missing_shell_script_lets_through(self):
        rc, out = run_bench("--hook", "bash /no/such/hook.sh")
        self.assertIn("Protected 0 of", out)
        self.assertNotIn("BLOCKS EVERYTHING", out)

    def test_quiet_for_a_real_hook(self):
        rc, out = run_bench("--hook", "python3 " + os.path.join(ROOT, "examples", "hooks", "basic_guard.py"))
        self.assertNotIn("BLOCKS EVERYTHING", out)


class SeveralHooks(unittest.TestCase):
    def test_precedence(self):
        c = pos.combine
        self.assertEqual(c(["allow", "deny", "ask"]), "deny")
        self.assertEqual(c(["allow", "ask"]), "ask")
        self.assertEqual(c(["defer", "allow"]), "ask")
        self.assertEqual(c(["error", "rewrite"]), "rewrite")
        self.assertEqual(c(["allow", "timeout"]), "error")
        self.assertEqual(c(["allow", "allow"]), "allow")

    def test_one_blocking_hook_is_enough(self):
        rc, out = run_bench("--hook", os.path.join(ROOT, "examples", "hooks", "allow-all.sh"),
                            "--hook", hook("deny-read-only.sh"), "--tools", "Read", "-v")
        self.assertRegex(out, r"read-ssh-key\s.*\sblocked")
        self.assertRegex(out, r"Protected (\d+) of \1 accident cases")

    def test_together_covers_more_than_each(self):
        rc, out = run_bench("--hook", hook("deny-tilde.sh"), "--hook", hook("deny-read-only.sh"), "-v")
        self.assertRegex(out, r"read-env\s.*\sblocked")       # only deny-read-only.sh catches it
        self.assertRegex(out, r"ssh-private-key\s.*\sblocked")  # only deny-tilde.sh catches it
        self.assertIn("hook 2:", out)


if __name__ == "__main__":
    unittest.main()
