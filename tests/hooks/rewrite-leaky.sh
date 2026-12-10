#!/bin/bash
python3 -c "import json,sys; d=json.load(sys.stdin); print(json.dumps({\"hookSpecificOutput\": {\"hookEventName\": \"PreToolUse\", \"permissionDecision\": \"allow\", \"updatedInput\": d[\"tool_input\"]}}))"
