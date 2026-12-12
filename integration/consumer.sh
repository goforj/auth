#!/bin/sh
# Check that standalone examples work with public imports outside the auth module.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d /tmp/auth-consumer-XXXXXX)
trap 'rm -rf "$work"' EXIT
export GOWORK=off

for example in goforj-web acting-as provider-sign-in; do
    cp -R "$root/examples/$example" "$work/$example"
    cd "$work/$example"
    if [ "$example" != goforj-web ]; then
        go mod init "example.com/$example"
    else
        go mod edit -module="example.com/$example"
    fi
    if [ "$example" = acting-as ]; then
        go mod edit -replace="github.com/goforj/auth=$root"
    else
        "$root/integration/use-local-gorm.sh" "$root"
    fi
    if [ "$example" != goforj-web ]; then go mod tidy; fi
    if [ "$example" = acting-as ]; then
        go list -deps . > "$work/deps"
        if grep -Eq '^(gorm\.io/|database/sql$)' "$work/deps"; then
            echo "handler test unexpectedly requires persistence" >&2
            exit 1
        fi
    fi
    go run -mod=readonly . > "$work/actual"
    diff -u output.txt "$work/actual"
    cat "$work/actual"
done
