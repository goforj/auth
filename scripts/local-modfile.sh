#!/bin/sh
# Exercise the current checkout without shipping local paths in driver manifests.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
dir=${1:?usage: local-modfile.sh MODULE COMMAND ...}
shift
cd "$root/$dir"
export GOWORK=off
if [ "$dir" = . ] || ! grep -Fxq "published $dir" "$root/scripts/module-manifest.txt"; then
    exec "$@"
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp go.mod "$work/local.mod"
cp go.sum "$work/local.sum"
while read -r kind sibling; do
    if [ "$kind" != published ] || [ "$sibling" = "$dir" ]; then continue; fi
    module=github.com/goforj/auth
    if [ "$sibling" != . ]; then module="$module/$sibling"; fi
    go mod edit -modfile="$work/local.mod" "-replace=$module=$root/$sibling"
done < "$root/scripts/module-manifest.txt"
GOFLAGS="${GOFLAGS:-} -modfile=$work/local.mod" "$@"
