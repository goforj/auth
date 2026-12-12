#!/bin/sh
# Go applies replacements only from the consuming App's go.mod.
set -eu
root=$1
for suffix in '' /authgorm /session/gormsession; do
    go mod edit "-replace=github.com/goforj/auth$suffix=$root$suffix"
done
