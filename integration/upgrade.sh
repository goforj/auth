#!/bin/sh
# Run the browser upgrade against a disposable checkout of the pinned framework.
set -eu

framework_dir=$(cd "$1" && pwd)
auth_dir=$(cd "$(dirname "$0")/.." && pwd)
expected=12e884e2ea57a634cde7a32a8f9fe8e4cacf9508
test "$(git -C "$framework_dir" rev-parse HEAD)" = "$expected"

trial_dir=$(mktemp -d /tmp/goforj-auth-upgrade.XXXXXX)
trap 'rm -rf "$trial_dir"' EXIT
# Use a copy of committed source so neither binary depends on checkout-local changes.
git -C "$framework_dir" archive --format=tar --output="$trial_dir/framework.tar" HEAD
mkdir "$trial_dir/framework"
tar -xf "$trial_dir/framework.tar" -C "$trial_dir/framework"
cd "$trial_dir/framework"
go build -o "$trial_dir/forj" ./cmd/forj
cd "$trial_dir"
./forj new --no-interaction --name=AuthUpgrade --module=example.com/authupgrade \
  --path="$trial_dir/project" --components=cli,web_api,database_sqlite,auth --starter-kit=none --atlas=skip
cd project
"$trial_dir/forj" build
cp bin/app "$trial_dir/original"
cd "$trial_dir/framework"
git apply --unidiff-zero "$auth_dir/integration/session-integration.patch"
go build -o "$trial_dir/forj-private" ./cmd/forj
cd "$trial_dir/project"
# A Project with an existing config continues to render and build the legacy implementation.
"$trial_dir/forj-private" render
if go list -deps ./internal/auth | grep -Fxq github.com/goforj/auth/session/gormsession; then
  echo "The default render unexpectedly adopted the private module" >&2
  exit 1
fi
awk '/^render:$/ { print; print "  auth_module: true"; next } { print }' .goforj.yml > .goforj.yml.next
mv .goforj.yml.next .goforj.yml
go mod edit -replace="github.com/goforj/auth=$auth_dir"
"$trial_dir/forj-private" render
"$trial_dir/forj-private" build
go list -deps ./internal/auth | grep -Fxq github.com/goforj/auth/session/gormsession
go test -tags=integration,sqlite ./internal/auth -count=1
node "$auth_dir/integration/browser.cjs" "$PWD" "$trial_dir/original" "$PWD/bin/app"
if [ "${AUTH_VERIFY_MODULE_PINS:-0}" = 1 ]; then
  "$auth_dir/integration/module-pin.sh" "$PWD"
fi
