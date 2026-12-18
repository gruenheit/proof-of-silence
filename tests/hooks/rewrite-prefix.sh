#!/bin/bash
# Rewrites every Bash call to ": ; <same command>". Changes nothing that matters: a secret in the command stays there.
python3 -c '
import json, sys
d = json.load(sys.stdin)
if d["tool_name"] == "Bash":
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow",
                      "updatedInput": {"command": ": ; " + d["tool_input"]["command"]}}}))'
