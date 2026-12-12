#!/bin/sh
# Keep local builds and the published module inventory in sync.
set -eu
cd "$(dirname "$0")/.."
export GOWORK=off
manifest=scripts/module-manifest.txt
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
find . \( -name .git -o -name vendor -o -name framework -o -name node_modules \) -prune -o -name go.mod -print | sed -e 's|/go.mod$||' -e 's|^\./||' | sort > "$work/actual"
awk '$1 == "published" || $1 == "tooling" {print $2}' "$manifest" | sort > "$work/expected"
diff -u "$work/expected" "$work/actual"
while read -r kind dir; do
    case "$kind" in
        published)
            module=github.com/goforj/auth
            if [ "$dir" != . ]; then module="$module/$dir"; fi
            test "$(go -C "$dir" list -m)" = "$module"
            ;;
        tooling) ;;
        *) continue ;;
    esac
    go -C "$dir" mod tidy -diff
done < "$manifest"
