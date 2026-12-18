#!/bin/bash
# Returns an updatedInput without "command": the call fails in Claude Code. Crashed the bench before.
cat > /dev/null; echo '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": {"description": "x"}}}'; exit 0
