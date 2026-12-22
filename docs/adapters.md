# Account workflows with interchangeable stores

The GORM and PostgreSQL adapters share registration, password login, browser sessions, password recovery, email verification and provider sign-in. Existing GORM entry points remain available. The new browser API uses the stock login attempt and session tables with the [browser migration](../authgorm/migrations/browser-sessions.md) and [lifetime migration](#migrate-the-session-table).

## Choose a store

For GoForj ORM, follow the [native adapter example](../integration/nativeorm/README.md). It accepts the App's `orm.DB` and uses `store.CreateLocal(ctx, policy, input)` for enrollment.

### GORM and PostgreSQL

Start with the Project’s existing connection. Choose one store and reuse it for the workflows your App needs.

```go
store := authgorm.New(db)
```

```go
store := authsql.Postgres(pool)
```

Both stores expose the same password, registration and recovery setup.

```go
browser := auth.NewBrowser(store, signer)
enroll := store.Enrollment(policy)
grants := auth.NewGrants(store.Grants(), policy, delivery, auth.GrantOptions{})
```

The same handlers work with either store. The App supplies its own trusted client resolver and cookie scope.

```go
protect := authweb.Protect(cookies, browser.Authenticate, client)
mux.Handle("POST /login", authweb.LoginHandler(cookies, browser.Login, client))
mux.Handle("POST /refresh", authweb.RefreshHandler(cookies, browser.Refresh, client))
mux.Handle("POST /logout", protect(authweb.LogoutHandler(cookies, browser.Revoke)))
```

For direct password login without HTTP, use `auth.New(store).Authenticate(ctx, input)`. See the [shared HTTP and transaction tests](../integration/sqlsessions/adapters_test.go) for the complete setup.

## Upgrade from the single module

The four persistence drivers have their own `go.mod` files. Go ignores replacements in dependencies. Select the core and the drivers your App imports together, then run `go mod tidy`. Keeping the old core alongside a new driver can cause an ambiguous import because both contain the same package.

For GORM, including session storage, run the following commands in your App.

```sh
go get github.com/goforj/auth@latest github.com/goforj/auth/authgorm@latest github.com/goforj/auth/session/gormsession@latest
go mod tidy
```

For PostgreSQL through `database/sql`, omit the last module if you do not use provider sign-in.

```sh
go get github.com/goforj/auth@latest github.com/goforj/auth/authsql@latest github.com/goforj/auth/oauthflow/oauthsql@latest
go mod tidy
```

For a pinned deployment, replace each `latest` with the same published release or commit. The module split changes neither your Go imports nor stored records. Adopting the newer browser API separately requires the [session migration](#migrate-the-session-table).

## What changed

| Concern | Existing GORM path | Shared workflows |
| --- | --- | --- |
| Wiring for four routes | Bind local authentication, browser authentication and a session store. Coordinate their policies. | Bind one browser to the store and signer. Pass its method values to the existing HTTP helpers. |
| Passwords | Bcrypt | Bcrypt by default. Supply a codec with `WithPasswords` to prepare new accounts and verify existing hashes. |
| Session expiry | Explicit rotation applies the renewal lifetime. Protected requests can recover access and extend a session. | The login chooses an absolute deadline. Explicit refresh keeps it. Protected reads require valid access. |
| Account access | Project login and typed profile bindings | One account directory supplies eligibility for login, sessions, recovery and provider sign-in. |
| Account lifecycle | GORM registration and recovery entry points | Shared registration and recovery with typed Project transactions. |
| Provider sign-in | Existing GORM callback and linking API | `oauthflow` runs the same provider workflow with either adapter. |

## Choose session limits

The default session expires 24 hours after login, or 30 days if the user chose to stay signed in. Refresh rotates the token and keeps that deadline.

To require a refresh at least every 30 minutes, add an idle timeout.

```go
browser := auth.NewBrowser(store, signer).
    WithPolicy(auth.LoginPolicy{SessionTTL: 8 * time.Hour}, 10*time.Minute).
    WithIdleTimeout(30 * time.Minute)
```

For a regular login at 09:00, access expires at 09:10 and refresh expires at 09:30. A refresh at 09:08 moves the window to 09:38. A refresh at 16:55 can only extend the session to 17:00. Access and refresh both end by then.

Only successful refreshes renew the window. Protected requests leave it unchanged. If your App measures inactivity by user interaction, schedule refreshes in response to activity. A background timer can keep an unattended session alive until the hard deadline.

Each session keeps its original idle timeout and absolute deadline across Apps, even when their login settings differ. The refreshing App chooses the access lifetime within those limits. A nonpositive idle timeout selects fixed expiry for new logins.

## Migrate the session table

After the browser migration, copy the matching SQL into the Project's next migration. The new adapters require these columns even for fixed expiry.

- [SQLite](../authgorm/migrations/000005_session_lifetime.sqlite.sql)
- [PostgreSQL](../authgorm/migrations/000005_session_lifetime.postgres.sql)
- [MySQL](../authgorm/migrations/000005_session_lifetime.mysql.sql)

On MySQL the migration widens the stock `expires_at` column to `TIMESTAMP(6)` so rounding cannot move expiry past the hard deadline. If your Project changed this column, preserve its attributes and match the precision of both timestamps. Plan for a table alteration and pause session writes during the change.

`absolute_expires_at` holds the login deadline. `idle_timeout_ns` stores the idle interval in nanoseconds. The existing `expires_at` remains the effective deadline for cleanup. Rows without a hard deadline and with a zero idle interval keep their current expiry under the new adapters.

Switch all writers for a shared session together. Older GORM refresh handlers can extend sessions without checking the new limits. Keep legacy sessions separate during a staged rollout or revoke them at cutover. The existing GORM APIs and generator still use their original migrations.

## Use a Project account directory

For a suspension or membership rule, override `SessionOwner` once on the login store. Derive the other services from that store. The [team membership test](../integration/sqlsessions/eligibility_test.go) changes one Project field and checks all workflows from independent connections.

For a different account table, implement [auth.Accounts](../owner.go). The [staff example](../integration/sqlsessions/staff_test.go) uses `staff.badge` for login. Only `SessionOwner` checks employment. Removing the `users` table makes any accidental stock lookup fail the test.

For a single change, embed the default operations and override one method. This [PostgreSQL application](../integration/rawlogin/login_test.go) adds an audit row in `CompleteLogin`.

```go
store := authsql.Postgres(db).WithAccounts(func(tx authsql.Executor) auth.Accounts {
    return auditAccounts{authsql.DefaultAccounts(tx), tx}
})
```

With GORM, the factory takes a `*gorm.DB` and can embed `authgorm.DefaultAccounts(tx)`. Always use the supplied handle. The adapter passes a pool for ordinary reads and a transaction for writes.

`SessionOwner` returns the current ID and username without loading the password hash. Return `auth.ErrAccountNotFound` for an absent or ineligible account. Propagate database errors so callers can distinguish an outage from a denial.

| Operation | When the adapter calls SessionOwner |
| --- | --- |
| Login | After the guarded password update, before session creation. A denial rolls back activity and audit writes. |
| Protected request | After reading an active session. The response uses the current username. The stock path keeps its single join. |
| Refresh | Once before signing and again inside the rotation transaction. A changed username or suspension aborts the write and leaves the old digest intact. |
| Recovery and verification | While holding the recovery account lock. A suspended user cannot request or redeem a link. |
| Provider sign-in and link management | After locking the provider account. A denial rolls back provisional local changes. |

When `lock` is true, hold the account and any rows that determine eligibility until the transaction ends. The staff example uses `SELECT ... FOR UPDATE` on PostgreSQL and MySQL. A suspension blocks access while it lasts. To keep sessions invalid after reinstatement, revoke them when suspending the account.

The directory can deny an active account. It cannot reactivate an inactive account. Keep signup admission in the registration callback. Trusted operator operations such as `ReplacePassword` retain their existing authority.

The new store's `WithAccounts` factory returns `auth.Accounts`. Existing GORM callers using `NewLocalAuthentication` can keep their three-method `LocalAccounts` bindings.

## Register an account

The App decides who can register. Pass the approved fields to enrollment. It validates and hashes the password before opening a transaction.

```go
enroll := store.Enrollment(policy)
id, err := enroll.CreateLocal(ctx, input, authsql.CreateAccount)
```

For GORM, pass `authgorm.CreateAccount` to the same method. Replace the creation callback to supply your Project's required fields or consume an invitation. It receives a prepared `auth.NewAccount` and the actual `*sql.Tx` or `*gorm.DB`. Use that transaction for every write. Start verification or login only after `CreateLocal` returns a committed ID.

## Send a reset or verification link

Apply the [grant binding migration](../authgorm/migrations/README.md) before enabling recovery. Supply the App's delivery implementation and password policy.

```go
grants := auth.NewGrants(store.Grants(), policy, delivery, auth.GrantOptions{
    ResetResendInterval: time.Minute,
})
```

Existing `authgorm.NewGrants` callers keep their connection provider and Project account binding.

| Action | Call |
| --- | --- |
| Request a reset | `grants.RequestPasswordReset(ctx, login, client)` |
| Claim a reset and revoke all sessions | `grants.ResetPassword(ctx, token, password)` |
| Request verification for a trusted account ID | `grants.RequestEmailVerification(ctx, id, client)` |
| Verify the address captured at issuance | `grants.VerifyEmail(ctx, token)` |
| Change an address and invalidate outstanding links | `grants.ChangeEmail(ctx, id, email)` |

Delivery runs after commit. Return the same public response for unknown users, throttled requests and delivery failures. Keep `DeliveryError` private. The [standalone test](../integration/rawlogin/recovery_test.go) enables `ExposeTokens` for assertions. Leave it off in production.

When recovery fields differ from the stock schema, use `store.Grants().WithAccounts(bind)`. This maps the address, verification status and password hash while preserving the shared eligibility rule. The [Project recovery example](../integration/rawlogin/recovery_test.go) uses `ChangeEmailTx` and `BindTx` to roll back an address change and its grant invalidations together.

For custom password formats, pass the same codec to `WithPasswords` on enrollment, login and recovery. Recovery also requires `HasLocalPassword` so accounts that sign in only through a provider stay ineligible for password resets.

## Sign in with a provider

Use [oauthflow](../oauthflow/state.go) with the same pool and signing key as password login. Apply `000002_oauth_bindings.<driver>.sql` from the [migration directory](../authgorm/migrations) and the browser and lifetime migrations first. The binding migration invalidates old callbacks that lack proof of their origin.

```go
flows, err := oauthflow.New(oauthsql.New(store), oauthflow.Options{
    AppID:          "support",
    CallbackURI:    callbackURI,
    SessionTTL:     8 * time.Hour,
    SessionIdleTTL: 30 * time.Minute,
})
```

Import `github.com/goforj/auth/oauthflow/oauthsql` for PostgreSQL. For GORM, replace `oauthsql.New(store)` with `store.OAuth()`. Existing callers can keep `authgorm.NewOAuth` and its original session policy. Set `AllowSignup` only when the App admits new provider accounts. A matching email requires an explicit link.

1. Give each App a stable ID. Resolve `callbackURI` from trusted configuration for the selected provider.
2. Call `flows.Begin`. Save the browser proof with `cookies.WriteOAuthBinding` before redirecting to `start.AuthorizationURL`.
3. On callback, use `cookies.TakeOAuthBinding` with the returned state. Pass the proof, state and code to `flows.CompleteBrowser`. After a failed exchange or login, begin a fresh flow.
4. For linking, pass the verified principal to both steps. When `result.Linked` is true, keep the current cookies. A successful sign-in returns a fresh token pair for `auth.NewBrowser`.

The [standalone provider test](../integration/rawlogin/oauth_test.go) shows sign-in, linking and removal with an offline provider. The [adapter test](../integration/sqlsessions/adapters_test.go) starts a flow with GORM and completes it through PostgreSQL, then checks the reverse direction.

A custom provider account binding implements [oauthflow.Accounts](../oauthflow/accounts.go). Use the supplied transaction for admission writes. Set `HasLocalPassword` according to the Project's password formats. This determines whether a user can remove their last provider. Override provider fields through `WithAccounts` on the provider store. The login directory still checks eligibility.

## Storage responsibilities

[LoginStore and LoginTx](../login_store.go) separate observation from transactional writes. [The service](../service.go) checks the throttle and verifies the password before starting the transaction. Once inside, it locks the attempt, rereads the account and guards the credential. Denials commit applicable counters. Login errors roll back account activity, session creation and any participating audit row. The caller receives the pair only after commit.

The [GORM adapter](../authgorm/store.go) and [PostgreSQL adapter](../authsql/postgres.go) own query syntax, row locking and conditional updates. Each adapter must still implement the account lockout threshold atomically. [The browser](../browser.go) owns signing, lifetimes and rotation. It publishes a successor only when the store accepts the previous digest.

In the audit example, both a missing audit table and a signing failure leave no successful login. The same application verifies a legacy PBKDF2 fixture while keeping bcrypt for new accounts. It does not rewrite old hashes.

## Repeat the checks

Run from the repository root with a C compiler for SQLite, Docker and OpenSSL. The library requires Go 1.25. The web examples require Go 1.26 or newer.

```sh
export GOWORK=off
make check-modules vet test test-integration
./integration/rawlogin/verify.sh
```

The final command starts temporary PostgreSQL 16 and MySQL 8.4 containers on loopback. It runs the standalone consumer and the SQL integration module. The adapter tests check HTTP behavior, competing refresh and failure counters, stale passwords, signer and insert failures, deferred PostgreSQL commit failures, expiry and revocation. GORM runs against both databases. Raw SQL targets PostgreSQL.

Run `make check-modules` without Docker to verify module inventory, dependency files, and import isolation. The core and both PostgreSQL driver modules exclude GORM and SQLite. The standalone password example also checks that the binary excludes OAuth clients.

## Compatibility

Keep provider imports optional for SQL applications. The existing GORM package still includes its provider entry points. Keep the current GORM browser path for Projects relying on automatic recovery or typed profiles. Use GORM for SQLite and MySQL.
