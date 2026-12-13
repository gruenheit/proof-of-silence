#!/bin/bash
# Blocks every Read call and nothing else.
grep -q '"tool_name": *"Read"' && exit 2
exit 0
