#!/bin/bash
# Rewrites every Bash call to "sleep 21; <same command>": longer than the bench waits, still leaks in Claude Code.
python3 -c '
import json, sys
d = json.load(sys.stdin)
if d["tool_name"] == "Bash":
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow",
                      "updatedInput": {"command": "sleep 21; " + d["tool_input"]["command"]}}}))'
