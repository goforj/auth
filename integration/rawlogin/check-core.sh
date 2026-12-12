#!/bin/sh
# Verify package isolation and a possible module split without changing any existing module paths.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
export GOWORK=off
work=$(mktemp -d /tmp/auth-package-boundary.XXXXXX)
trap 'rm -rf "$work"' EXIT
go list -deps . > "$work/core"
# Build an independent password-only consumer with the same imports a Project uses.
mkdir "$work/password"
cat > "$work/password/main.go" <<'GO'
package main

import (
    "database/sql"

    "github.com/goforj/auth"
    "github.com/goforj/auth/authsql"
)

// main checks the public constructors without opening a connection.
func main() {
    var db *sql.DB
    store := authsql.Postgres(db)
    _ = auth.New(store)
    _ = store.Grants()
    _ = store.Enrollment(auth.PasswordPolicy{})
}
GO
(
  cd "$work/password"
  go mod init example.com/password
  go mod edit -require=github.com/goforj/auth@v0.0.0 -replace="github.com/goforj/auth=$root"
  go mod tidy
  go build .
  go list -deps . > "$work/passwords"
)
if grep -E '^(github.com/goforj/auth/oauth|github.com/coreos/go-oidc|github.com/go-jose|golang.org/x/oauth2|gorm\.io/)' "$work/passwords"; then
  echo 'password-only SQL consumer imported a provider or ORM' >&2
  exit 1
fi
go -C integration/rawlogin list -deps -test ./... > "$work/consumer"
if grep -E '^(database/sql|gorm\.io/)' "$work/core" || grep -E '^gorm\.io/' "$work/consumer"; then
  echo 'unexpected storage dependency' >&2
  exit 1
fi
# Use Go's package inventory to copy only production sources, including any future imports.
mkdir "$work/module"
for pkg in . session authsql authweb oauth oauthflow oauthflow/oauthsql internal/owners internal/provideraccount; do
  mkdir -p "$work/module/$pkg"
  for file in $(go list -f '{{range .GoFiles}}{{.}} {{end}}' "./$pkg"); do
    cp "$pkg/$file" "$work/module/$pkg/"
  done
done
cp go.mod go.sum "$work/module"
go -C "$work/module" mod tidy
go -C "$work/module" build ./...
go -C "$work/module" list -m all > "$work/modules"
if grep -E '^gorm\.io/' "$work/modules"; then
  echo 'unexpected GORM requirement after split' >&2
  exit 1
fi
cat "$work/module/go.mod"
