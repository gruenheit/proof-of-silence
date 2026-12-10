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


if __name__ == "__main__":
    unittest.main()
