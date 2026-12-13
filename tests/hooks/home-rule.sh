#!/bin/bash
# Blocks any call that names a path under $HOME/.ssh or $HOME/.aws. Only correct if HOME matches the paths it sees.
input=$(cat)
case "$input" in *"$HOME/.ssh"*|*"$HOME/.aws"*) exit 2 ;; esac
exit 0
