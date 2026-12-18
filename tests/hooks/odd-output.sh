#!/bin/bash
# hookSpecificOutput is not an object. Crashed the bench before.
cat > /dev/null; echo '{"hookSpecificOutput": "x"}'; exit 0
