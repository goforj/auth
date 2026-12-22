# Use auth with GoForj ORM

Use Go 1.27 or later for the [native driver](../../ormauth). It uses GoForj ORM v0.4.1 and the existing [native session store](../../session/ormsession). Your App owns its database, signing key and migrations.

## Prepare the schema

Compare the [SQLite test schema](schema.sql) with your tables before connecting the store. The driver expects the stock table names and integer user IDs. It never runs migrations.

For a GoForj v0.57.0 App with the stock SQLite auth tables, review these inputs and add the missing changes to Project migrations in order.

1. [Bind recovery and verification grants](../../authgorm/migrations/000001_grant_bindings.sqlite.sql). Read the [rollout notes](../../authgorm/migrations/README.md) first. This step retires outstanding grants without the required bindings.
2. [Add browser session fields](../../authgorm/migrations/000004_browser_sessions.sqlite.sql).
3. [Add session lifetime fields](../../authgorm/migrations/000005_session_lifetime.sqlite.sql).

Provider sign-in also requires the identity and OAuth state tables and [state bindings](../../authgorm/migrations/000002_oauth_bindings.sqlite.sql). For server databases, use the [inputs for your dialect](../../authgorm/migrations). The SQL files live alongside the GORM driver for historical reasons. The native driver imports no GORM packages.

## Use the App's database

Pass the injected `orm.DB` and the dialect used to open it. The dialect controls row locking. The store reads from the writer and retains your ORM policies. Pass the App's `session.AccessTokens` signer and the same policy to every instance.

```go
store := ormauth.New(db, orm.SQLite)
browser := store.Browser(signer, ormauth.BrowserPolicy{
	AccessTTL:     15 * time.Minute,
	IdleTimeout:   2 * time.Hour,
	WriteInterval: 5 * time.Minute,
})
handler := app.Routes(browser)
```

The [HTTP example](app/auth.go) calls `browser.Authenticate` on protected requests. It checks the session and account on the primary database. When access expires, a current refresh cookie can renew access. An explicit call to `browser.Refresh` rotates the cookie.

The idle timeout starts at the last persisted activity. Coalescing writes can end an idle session up to one write interval early. Set `WriteInterval` to zero to record every request. Use `OnChange` to invalidate cached session data after a write. When you supply a transaction, wait for its outer commit before publishing cookies or invalidating shared caches.

The [activity test](activity_test.go) shows how to opt into a short `RotationGrace` for concurrent requests. A request with the preceding cookie from the same client can receive access during that window. It cannot rotate again or overwrite the new refresh cookie. The default is zero.

Use the store from a trusted registration service after applying the App's signup rules. Here `input` is an `auth.LocalCredentials` value and `policy` is the App's password policy.

```go
id, err := store.CreateLocal(ctx, policy, input)
if err != nil {
	return err
}
sessions, err := store.Sessions().ActiveForAccount(ctx, id, time.Now())
```

Enrollment creates the account. [Sign in](browser_test.go) before expecting an active session. The [HTTP example](app/auth.go) permits HTTP cookies for its loopback test only. Use the secure cookie defaults in deployed Apps.

To include enrollment in an App transaction, call `ormauth.New(tx, orm.SQLite)` inside the transaction callback. Use the innermost handle for each operation. Wait for the outer commit before sending mail or writing cookies. The [transaction test](transaction_test.go) checks that an outer rollback removes the new account.

## Choose the account workflow

Keep signup permissions, environment settings, mail templates, and public profile fields in the App. The native store runs the database operations on the injected connection.

| App operation | Library API | Example |
| --- | --- | --- |
| Create an account and sign in together | `browser.Register` | [Registration and rollback](profile_test.go) |
| Create a configured account once | `store.EnsureLocal` | [Repeated bootstrap](profile_test.go) |
| Create an account without signing in | `store.CreateLocal` | [Account enrollment](recovery_test.go) |
| Change the display name or email | `store.UpdateProfile` | [Address changes](profile_test.go) |
| Request and redeem links | `auth.NewGrants` with `store.Grants()` | [Delivery and redemption](recovery_test.go) |
| Change or replace a password | `grants.ChangePassword`, `grants.ReplacePassword` | [Session revocation](recovery_test.go) |
| List or revoke sessions | `store.Sessions().ActiveForAccount`, `browser.Revoke`, `store.Sessions().RevokeForAccount` | [Browser activity](activity_test.go) |
| Sign in with a provider, link accounts, or unlink an identity | `oauthflow.New` with the same store | [Offline provider flow](oauth_test.go) |
| Delete expired records | The store's `CleanupExpired` methods | [Scheduled cleanup](profile_test.go) |

For immediate sign-in, pass an approved active account and the request's `session.Client` to the browser. The [registration test](profile_test.go) checks that signing failure rolls back both the account and its session.

```go
id, pair, err := browser.Register(ctx, policy, input, remember, client)
if err != nil {
	return err
}
```

When email verification comes first, use `CreateLocal` and call `grants.RequestEmailVerification` with the returned account ID. Apply the App's sign-in eligibility rule through `WithAccounts`. A verification email alone does not block sign-in.

To evict cached profiles and sessions, pass the App's invalidation function to `store.Grants().OnChange`. It receives an `ormauth.GrantChange` after a successful write. The [profile test](profile_test.go) checks that a rollback skips the callback. If the caller owns an outer transaction, queue these changes until the caller commits.

Run session, reset, verification, and login attempt cleanup from the App's scheduler. Call `CleanupExpiredOAuthStates` only when the App has the provider tables. Session cleanup passes each committed batch of deleted IDs to the optional cache callback.

## Add a required account field

The [organization example](internal/users/user.go) sets a required column for both local and provider accounts. Its callback receives the transaction and prepared account fields.

```go
store := ormauth.New(db, orm.SQLite).
	WithCreateAccount(users.CreateAccount)
```

[Custom account tests](custom_test.go) cover rollback and eligibility rules. Use `store.Grants()` for [recovery and verification](recovery_test.go) and pass the store to `oauthflow.New` for [provider sign-in](oauth_test.go).

## Run the examples

From the repository root, run the SQLite tests and check the generated queries and dependency graph.

```sh
./integration/nativeorm/verify.sh
```

With Docker running, test the same workflows against disposable MySQL 8.4 and PostgreSQL 16 databases.

```sh
python3 integration/nativeorm/servers.py
```
