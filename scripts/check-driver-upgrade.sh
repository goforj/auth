#!/bin/sh
# Exercise an external consumer against Git revisions, with no workspace or replacements.
set -eu
ref=${1:?usage: check-driver-upgrade.sh COMMIT}
base=398a55aec955511edd53e88f4843bb0d24df9f84
root=github.com/goforj/auth
export GOWORK=off
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
go mod init example.com/upgrade
cat >drivers.go <<'GO'
// Package upgrade uses the same public import paths on both sides of the split.
package upgrade

import (
	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/authsql"
	"github.com/goforj/auth/oauthflow/oauthsql"
	"github.com/goforj/auth/session/gormsession"
)

var _, _, _, _, _ = auth.New, authgorm.New, authsql.Postgres, oauthsql.New, gormsession.New
GO
go get "$root@$base"
go mod tidy
go build -mod=readonly .
drivers="authgorm session/gormsession authsql oauthflow/oauthsql session/ormsession ormauth authapp"
set -- "$root@$ref"
for driver in $drivers; do set -- "$@" "$root/$driver@$ref"; done
go get "$@"
# The native driver first appears after the original single-module release.
cat >native.go <<'GO'
package upgrade

import (
    "github.com/goforj/auth/authapp"
    "github.com/goforj/auth/ormauth"
    "github.com/goforj/auth/session/ormsession"
)

var _, _, _ = ormsession.New, ormauth.New, authapp.NewService
GO
go mod tidy
go build -mod=readonly .
version=$(go list -m -f '{{.Version}}' "$root@$ref")
for spec in "$@"; do
    module=${spec%@*}
    actual=$(go list -m -f '{{.Version}} {{if .Replace}}replacement{{else}}upstream{{end}}' "$module")
    test "$actual" = "$version upstream"
done
for driver in $drivers; do
    mkdir "$work/${driver##*/}"
    cd "$work/${driver##*/}"
    go mod init "example.com/${driver##*/}"
    printf 'package consumer\nimport _ "%s/%s"\n' "$root" "$driver" > consumer.go
    go get "$root/$driver@$ref"
    go mod tidy
    go build -mod=readonly .
    go list -m all > modules
    case "$driver" in
        authsql|oauthflow/oauthsql|session/ormsession|ormauth|authapp) if grep '^gorm.io/' modules; then exit 1; fi ;;
    esac
done
