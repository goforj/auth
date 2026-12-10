#!/bin/sh
# Run the browser upgrade against a disposable checkout of the pinned framework.
set -eu

# enable_module opts a stock generated Project into versioned auth.
enable_module() {
  awk '/^render:$/ { print; print "  auth_module: true"; next } { print }' .goforj.yml > .goforj.yml.next
  mv .goforj.yml.next .goforj.yml
}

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
if [ "${AUTH_VERIFY_MODULE_PINS:-0}" = 1 ]; then
  # Both historical library versions must be consumed by a Project generated against their common API.
  pin_fixture=66c31d5000a1fd0905574451d8f680323b9f5ff0
  git -C "$auth_dir" show "$pin_fixture:integration/session-integration.patch" > "$trial_dir/pin-fixture.patch"
  mkdir "$trial_dir/pin-framework"
  tar -xf "$trial_dir/framework.tar" -C "$trial_dir/pin-framework"
  cd "$trial_dir/pin-framework"
  git apply --unidiff-zero "$trial_dir/pin-fixture.patch"
  go build -o "$trial_dir/pin-forj" ./cmd/forj
  cp -R "$trial_dir/project" "$trial_dir/pin-project"
  cd "$trial_dir/pin-project"
  enable_module
  "$trial_dir/pin-forj" render
  "$auth_dir/integration/module-pin.sh" "$PWD"
fi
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
enable_module
go mod edit -replace="github.com/goforj/auth=$auth_dir"
"$trial_dir/forj-private" render
"$trial_dir/forj-private" build
go list -deps ./internal/auth | grep -Fxq github.com/goforj/auth/session/gormsession
go test -tags=integration,sqlite ./internal/auth -count=1
python3 "$auth_dir/integration/customized-project.py" "$PWD" "$trial_dir/forj-private"
node "$auth_dir/integration/browser.cjs" "$PWD" "$trial_dir/original" "$PWD/bin/app"
node "$auth_dir/integration/browser-sliding.cjs" "$PWD" "$PWD/bin/app" "$trial_dir/framework"
if [ "${AUTH_VERIFY_MODULE_PINS:-0}" = 1 ]; then
  owner_ref=${AUTH_OWNER_MODULE_REF:-$(git -C "$auth_dir" rev-parse HEAD)}
  "$auth_dir/integration/owner-pin.sh" "$PWD" "$trial_dir/forj-private" "$owner_ref"
fi
if [ -n "${AUTH_MEASURE_REQUESTS:-}" ]; then
  python3 "$auth_dir/integration/request-cost.py" "$PWD" "$trial_dir/original" "$PWD/bin/app" --requests "$AUTH_MEASURE_REQUESTS"
fi
