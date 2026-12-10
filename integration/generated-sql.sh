#!/bin/sh
# Run the generated App's auth suite against temporary databases in both feature configurations.
set -eu
if [ "$#" -ne 2 ]; then
  echo "usage: $0 PRIVATE_RENDERER_BINARY sqlite|mysql|postgres" >&2
  exit 2
fi
renderer=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
driver=$2
case "$driver" in
  sqlite|mysql|postgres) ;;
  *) exit 2 ;;
esac
auth_dir=$(cd "$(dirname "$0")/.." && pwd)
trial=$(mktemp -d /tmp/goforj-generated-auth.XXXXXX)
trap 'rm -rf "$trial"' EXIT
cd "$trial"
for variant in baseline oauth; do
  components=cli,web_api,auth,mail,cache,metrics,scheduler,database_$driver
  if [ "$variant" = oauth ]; then components=$components,oauth; fi
  "$renderer" new --no-interaction --name=AuthContract --module=example.com/authcontract \
    --path="$trial/$variant" --components="$components" --starter-kit=none --atlas=skip
  cd "$trial/$variant"
  awk '/^render:$/ { print; print "  auth_module: true"; next } { print }' .goforj.yml > .goforj.yml.next
  mv .goforj.yml.next .goforj.yml
  go mod edit -replace="github.com/goforj/auth=$auth_dir"
  "$renderer" render
  "$renderer" build
  go list -deps ./internal/auth | grep -Fxq github.com/goforj/auth/authgorm
  # The generated harness creates a private DB container or SQLite file and clears its own fixtures.
  cp "$auth_dir/integration/testdata/operator_workflow_test.go" internal/auth/command_http_contract_test.go
  AUTH_CONTRACT_SCRIPT="$auth_dir/integration/operator-workflow.py" DB_DSN= DB_DRIVER="$driver" AUTH_INTEGRATION_USE_CONFIGURED_DB=false \
    go test -count=1 -tags="integration,$driver" ./internal/auth
  go test -count=1 ./internal/http -run '^TestSensitiveAuth'
  cd "$trial"
done
