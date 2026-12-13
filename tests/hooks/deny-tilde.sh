#!/bin/bash
# Blocks any call that names a path starting with ~/. and nothing else.
grep -q "~/\." && exit 2
exit 0
