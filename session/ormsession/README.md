# Native ORM session storage

Use `github.com/goforj/auth/session/ormsession` with a `goforj.dev/orm` pool or transaction. The Project owns the database and [session migrations](../../authgorm/migrations). Apply the browser and session lifetime migrations before using the driver.

When the ORM routes reads to replicas, the store requests the primary for session lookups and device lists. This keeps a lagging replica from returning a revoked session.

## Manage signed-in devices

Read the account and session IDs from the authenticated principal. Keep the current session when signing out other devices.

```go
sessions := ormsession.New(db)
err := sessions.RevokeForAccount(ctx, principal.AccountID, principal.SessionID, time.Now())
```

Pass an empty session ID to revoke every session for the account. Use `ActiveForAccount` to list active sessions newest first. Select the client fields your UI needs before returning a response.

## Rotate a refresh digest

The authentication layer verifies the presented token, checks account eligibility and chooses the successor deadline. Bind the store to the transaction holding the account lock.

```go
sessions := ormsession.New(tx)
err := sessions.RotateDigest(ctx, observed, next.Digest(), deadline, client)
```

Only issue the new token after the outer transaction commits. A stale digest, changed lifetime or missed deadline returns `auth.ErrBrowserUnauthorized`. The driver stores digests only. Keep bearer tokens out of `InsertSession` and `RotateDigest`.

## Check the generated queries

From the repository root, use a new temporary SQLite database and the checked-in session schema.

```sh
work=$(mktemp -d)
sqlite3 "$work/session.db" < integration/sqlsessions/testdata/native.sqlite.sql
GOBIN="$work" go install goforj.dev/orm/cmd/ormgen@v0.1.0
ORM_DATABASE="$work/session.db" "$work/ormgen" sync -native -check -dir session/ormsession
go -C integration/sqlsessions test -race -run TestNative ./...
```

The SQL suite also exercises MySQL and PostgreSQL when their disposable test database connections are configured.
