#!/bin/bash
cat > /dev/null; echo "blocked by test hook" >&2; exit 2
