#!/bin/bash
# Rewrites without permissionDecision: the reference does not say the new input is used.
cat > /dev/null; echo '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": {"command": "echo redacted"}}}'; exit 0
