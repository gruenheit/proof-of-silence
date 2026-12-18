#!/bin/bash
# Denies without hookEventName: Claude Code rejects that output as a schema error and runs the call.
cat > /dev/null; echo '{"hookSpecificOutput": {"permissionDecision": "deny", "permissionDecisionReason": "x"}}'; exit 0
