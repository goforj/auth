#!/bin/sh
# Verify an App can upgrade a private auth module and retain that version on rerender.
set -eu
if [ "$#" -ne 3 ]; then
  echo "usage: $0 PROJECT PRIVATE_RENDERER NEWER_AUTH_REF" >&2
  exit 2
fi
project=$(cd "$1" && pwd)
renderer=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
trial=$(mktemp -d /tmp/goforj-owner-pin.XXXXXX)
trap 'rm -rf "$trial"' EXIT
cp -R "$project" "$trial/project"
cd "$trial/project"
export GOWORK=off
floor=$(go list -m -f '{{.Version}}' github.com/goforj/auth)
selected=$(go list -m -f '{{.Version}}' "github.com/goforj/auth@$3")
if [ "$floor" = "$selected" ]; then
  echo "The owner pin test requires a private commit newer than the renderer minimum" >&2
  exit 1
fi
# Select all modules together so Go never sees both copies of a moved package.
set --
for suffix in '' /authgorm /session/gormsession; do
  module=github.com/goforj/auth$suffix
  go mod edit "-dropreplace=$module" "-require=$module@$selected"
  set -- "$@" "$module@$selected"
done
go get "$@"
"$renderer" render
for suffix in '' /authgorm /session/gormsession; do
  actual=$(go list -m -f '{{.Version}} {{if .Replace}}replacement{{else}}remote{{end}}' "github.com/goforj/auth$suffix")
  test "$actual" = "$selected remote"
done
"$renderer" build
echo "App retained all three remote module selections at $selected through render and build."
