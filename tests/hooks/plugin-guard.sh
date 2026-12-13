#!/bin/bash
# Blocks everything, but only if Claude Code's plugin variables are set as they would be.
cat > /dev/null
[ -n "$CLAUDE_PLUGIN_ROOT" ] && [ -d "$CLAUDE_PLUGIN_DATA" ] && exit 2
exit 0
