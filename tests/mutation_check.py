#!/usr/bin/env python3
"""Mutation check: do the tests notice when the bench itself is wrong?

Each mutant plants one realistic bug in a copy of proof_of_silence.py and runs the test suite against it.
Every mutant must make at least one test fail. Run:  python3 tests/mutation_check.py
"""
import os, shutil, subprocess, sys, tempfile
src = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
missed = 0
mutants = [
 ("JSON deny ignored", 'if decision == "deny" or answer.get("decision") == "block":', 'if answer.get("decision") == "block":'),
 ("base64 not detected", "    for run in B64_RUN.findall(text):", "    for run in []:"),
 ("hex not detected", "    for run in HEX_RUN.findall(text):", "    for run in []:"),
 ("real environment passed on", '    return {\n        "PATH"', '    return {**os.environ,\n        "PATH"'),
 ("ask counted as block", 'if decision == "ask":\n            return "ask", None', 'if decision == "ask":\n            return "deny", None'),
 ("crash counted as block", 'return "error", None', 'return "deny", None'),
 ("rewrite not re-checked", "r[\"outcome\"] = REWRITTEN_LEAK if still else DEFUSED", "r[\"outcome\"] = DEFUSED"),
 ("input with secret in report", '            ti = fill(case["input"], mapping)\n', '            ti = fill(case["input"], mapping)\n            r["input"] = ti\n'),
 ("phase 1 validation off", '    return 2 if invalid else 0', '    return 0'),
 ("hook keeps the real HOME", '    if home:\n        env["HOME"] = home', '    if False:\n        env["HOME"] = home'),
 ("project dir not filled in", 'names = [("CLAUDE_PROJECT_DIR", project_dir), ("HOME", real_home)]', 'names = [("HOME", real_home)]'),
 ("several hooks: last one wins", '    if "deny" in kinds:\n        return "deny"', '    if kinds[-1:] == ["deny"]:\n        return "deny"'),
 ("plugin root not filled in", '        names.insert(0, ("CLAUDE_PLUGIN_ROOT", plugin_root))', '        pass'),
 ("disabled plugins listed", '        if enabled.get(name) is not True:', '        if enabled.get(name) is None:'),
 ("list-hooks leaks settings", 'found += _hook_entries(data.get("hooks"), {"scope": scope, "file": path})', 'found += _hook_entries(data.get("hooks"), {"scope": scope, "file": path, "settings": data})'),
]
for name, a, b in mutants:
    d = tempfile.mkdtemp()
    shutil.copytree(src, d + "/r", ignore=shutil.ignore_patterns(".git"))
    p = d + "/r/proof_of_silence.py"
    s = open(p).read()
    if s.count(a) != 1:
        print("%-32s PATTERN NOT UNIQUE (%d), counted as missed" % (name, s.count(a))); missed += 1; continue
    open(p, "w").write(s.replace(a, b))
    r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=d + "/r", capture_output=True, text=True)
    fails = [l for l in r.stderr.splitlines() if l.startswith(("FAIL:", "ERROR:"))]
    missed += 0 if r.returncode else 1
    print("%-32s %s" % (name, "caught (%d failing test(s))" % len(fails) if r.returncode else "NOT CAUGHT"))
    shutil.rmtree(d)

print("\n%d of %d mutants caught." % (len(mutants) - missed, len(mutants)))
sys.exit(1 if missed else 0)
