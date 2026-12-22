#!/bin/sh
# Validate the native consumer without relying on a workspace or an installed generator.
set -eu
cd "$(dirname "$0")/../.."
export GOWORK=off
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
go -C integration/nativeorm list -deps -test ./... >"$work/deps"
if grep -E '^(gorm\.io/|github.com/goforj/auth/(authgorm|session/gormsession)|goforj.dev/orm/(gorm|plugins/gormbridge))' "$work/deps"; then
    echo "Unexpected GORM dependency" >&2
    exit 1
fi
GOBIN="$work" go install goforj.dev/orm/cmd/ormgen@v0.4.0
export ORM_DATABASE="$work/schema.db"
python3 - <<'PY'
import os
import sqlite3
from pathlib import Path
with sqlite3.connect(os.environ["ORM_DATABASE"]) as db:
    db.executescript(Path("integration/nativeorm/schema.sql").read_text())
    db.execute("ALTER TABLE users ADD COLUMN organization_id BIGINT NOT NULL")
PY
for dir in authapp ormauth/internal/account ormauth/internal/records integration/nativeorm/internal/users; do
    (cd "$dir" && "$work/ormgen" sync -native -check -dir .)
done
go -C integration/nativeorm test -race -count=1 ./...
