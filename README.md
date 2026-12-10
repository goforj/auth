<p align="center"><img src="docs/assets/logo.png" width="280" alt="auth"></p>

# Auth

Authenticate accounts in Go while keeping the user model, migration history, and authorization rules in your application. The module handles passwords, recovery grants, provider identities, and revocable browser sessions. Its GORM adapters use the application's database connection.

[![Tests](https://github.com/goforj/auth/actions/workflows/test.yml/badge.svg)](https://github.com/goforj/auth/actions/workflows/test.yml)

## Quick start

With access to the private repository, run the SQLite example from the checkout.

```sh
go run ./examples/browser-authentication
```

The example starts after the App has verified account 42. It creates a temporary account table and session schema, authenticates a request to `GET /me`, rotates the credential, and revokes the session. In a deployed App, use the owning database connection and a persistent signing key shared by replicas. [Runnable browser example](examples/browser-authentication/main.go)

### Authenticate a protected request

```go
browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer, authgorm.BrowserPolicy{AccessTTL: time.Minute, SessionTTL: 24 * time.Hour, IdleTTL: 30 * time.Minute})
verified, err := browser.Authenticate(ctx, access, refresh.Encode(), client)
if err != nil {
	return err
}
principal, _ := auth.FromContext(verified.Context(ctx))
fmt.Println("Signed in as account", principal.AccountID)
// Signed in as account 42
```

Pass the resulting context to downstream handlers. Your App can load permissions using the principal's account ID. For a renamed table or a custom profile, implement `authgorm.BrowserAccounts[Profile]` using your own account model. The binding reads eligibility and performs targeted activity updates.

Apply the browser tracking migration before enabling refresh recovery. Pass both cookie values to `Authenticate`. When `verified.Tokens` is present, pass it to `authweb.Cookies.Write` to update the browser. The explicit refresh endpoint uses `browser.Refresh`. [Complete browser example](examples/browser-authentication/main.go) · [Browser session migration](authgorm/migrations/browser-sessions.md)

### Protect a standard HTTP handler

```go
protect := authweb.Protect(authweb.Cookies{}, browser.Authenticate, directClient)
mux := http.NewServeMux()
mux.Handle("GET /me", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	profile, _ := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
	fmt.Fprintln(w, profile.DisplayName)
})))
```

This handler receives the typed public profile after a successful authentication. `directClient` reads the peer address from the connection. If the App runs behind a proxy, pass the client resolver that implements its trusted proxy policy. The middleware writes cookie changes before invoking the handler and returns a generic error if the database is unavailable.

## Work with session storage directly

The lower-level store supports Projects that assemble their own credential and eligibility checks. Run `go run ./examples/browser-session` to create, authenticate, rotate, and revoke one session. [Complete storage example](examples/browser-session/main.go)

### Create and authenticate

```go
sessions := gormsession.New(func() (*gorm.DB, error) { return db, nil }, 30*time.Minute)
client := gormsession.Client{UserAgent: "Example browser"}
row, refresh, err := sessions.Create(ctx, 42, 24*time.Hour, client)
if err != nil {
	return err
}
access, err := signer.Sign(session.Access{AccountID: row.UserID, SessionID: row.ID, ExpiresAt: time.Now().Add(15 * time.Minute)})
if err != nil {
	return err
}
active, err := sessions.Authenticate(ctx, signer, access)
if err != nil {
	return err
}
fmt.Println("Signed in as account", active.UserID)
// Signed in as account 42
```

The browser receives the signed access token and the encoded refresh credential in secure, HTTP-only cookies. On a protected request, `Authenticate` verifies the signature and expiry, reads the current database record, and matches the session's owner. The App checks that the account is eligible and applies its own permissions.

### Rotate and revoke

```go
next, _, err := sessions.Rotate(ctx, refresh, 24*time.Hour, client)
if err != nil {
	return err
}
fmt.Println("Refresh credential changed:", next.Digest() != refresh.Digest())
// Refresh credential changed: true
if err := sessions.Revoke(ctx, active.UserID, active.ID); err != nil {
	return err
}
_, err = sessions.Authenticate(ctx, signer, access)
fmt.Println("Session revoked:", errors.Is(err, gormsession.ErrInactive))
// Session revoked: true
```

`Rotate` updates the stored digest only if the presented credential is still current and the session is active. Send the next cookie after the write succeeds. `Renew` extends an active session without rotating its secret. A failed conditional write returns `gormsession.ErrInactive`. An unavailable database returns an operational error. Revocation takes effect on the next authentication read across App instances sharing that database.

## Enroll a member with a custom schema

An invitation can determine a required organization ID. Pass a creation function that claims the invitation and inserts the member using the transaction supplied by `CreateLocal`. The Project owns both tables. A failed insert rolls back the invitation claim.

```go
id, err := enrollment.CreateLocal(ctx, credentials, func(ctx context.Context, tx *gorm.DB, account auth.NewAccount) (int64, error) {
	organizationID, err := claimInvitation(ctx, tx, proof, account.Email)
	if err != nil {
		return 0, err
	}
	row := member{Email: account.Email, PasswordHash: account.PasswordHash, OrganizationID: organizationID}
	err = tx.Create(&row).Error
	return row.ID, err
})
```

The stock `users` table uses `authgorm.CreateAccount` as the creation function. Run the custom example with `go run ./examples/invited-member`. [Complete invitation example](examples/invited-member/main.go)

## Authenticate an account

`authgorm.NewLocalAuthentication` takes a connection function, an account binding, and an `auth.LoginPolicy`. Use `authgorm.DefaultLocalAccounts` for the stock user schema. For a different schema, bind `authgorm.LocalAccounts` to the database handle supplied for that operation. A successful password check creates the session and updates the account in one transaction. The account adapter updates only the relevant authentication columns. [Authentication implementation](authgorm/login.go) · [Account binding](authgorm/login_accounts.go)

A protected handler can read an `auth.Principal` from the request context after authentication middleware has verified the session and account. The principal carries the account ID and session ID. Load the application's organization, roles, or permissions using that ID. [Request principal](principal.go)

## Serve password recovery

`authgorm.NewGrants` binds the account adapter, password policy, and the application's mail delivery. Reset requests have the same public success response for an unknown login, an accepted request, or a delivery failure. The delivery callback runs after the database commit. A valid reset replaces the password and revokes outstanding sessions in one transaction. [Recovery operations](authgorm/grants.go) · [Migration inputs and deployment order](authgorm/migrations/README.md)

Mount `authweb.RequestPasswordReset`, `authweb.ConfirmPasswordReset`, and `authweb.ConfirmEmail` independently. Pass a GoForj web context or call `authweb.JSON(w, r)` in a standard HTTP handler. Supply the request's trusted client address, a function to clear cookies after a successful reset, and the public profile your application returns after verification. Keep operational errors in application logs. Enable `GrantOptions.ExposeTokens` only for an explicitly configured local development workflow. [HTTP handlers](authweb/recovery.go)

## Sign in with a provider

The optional `oauth` package includes GitHub, Google, Microsoft, and Apple clients. A Project can supply another implementation of `oauth.Provider`. The GORM integration claims a browser-bound state before it exchanges the authorization code. A verified identity is keyed by provider and subject. An email collision requires an explicit link from an authenticated session. [Provider contract](oauth/provider.go) · [OAuth tests](authgorm/oauth_test.go)

## Customize a generated App

The private generator seeds the user model, migration files, and an auth provider for each App. To add an optional field, edit the Project model and add a migration. To use a different account table, bind its credential lookups and targeted updates in the provider. The same local-login, grant, and OAuth services then work against your schema. The members fixture uses a required organization and a separate invitation table. [Members model](integration/testdata/custommembers/internal/members/member.go) · [App provider](integration/testdata/custommembers/app/auth.go) · [Adapter contract tests](authgorm/accounttest/README.md)

Edit `app/auth_routes.go` or `app/<name>/auth_routes.go` to replace one endpoint, including its middleware policy. Bind a branded mailer or adjust public signup in the App provider. The renderer preserves those edits across module upgrades. Your application owns roles and permissions. [Private generator adoption](integration/README.md)

If you need different credential or session semantics, copy the module at your selected revision into `third_party/goforj-auth`, keep its module declaration, and record the upstream revision. Run this from the Project root to select the copy.

```sh
go mod edit -replace=github.com/goforj/auth=./third_party/goforj-auth
```

Rerendering preserves the replacement. To resume upstream upgrades, remove the replacement with `go mod edit -dropreplace=github.com/goforj/auth` and select the desired revision with `go get`.

## API index

| Category | Functions |
| --- | --- |
| Protect an HTTP handler | [Protect, ProfileFromContext](#protect-a-standard-http-handler) |
| Authenticate a protected request | [NewBrowserAuthentication, Authenticate, Context, FromContext](#authenticate-a-protected-request) |
| Open and use a session | [New, Create, Sign, Authenticate, Active](#create-and-authenticate) |
| Enroll a local account | [NewEnrollment, CreateLocal, CreateAccount](#enroll-a-member-with-a-custom-schema) |
| Authenticate a local account | [NewLocalAuthentication, Authenticate, FromContext](#authenticate-an-account) |
| Serve verification and password recovery | [NewGrants, RequestPasswordReset, ConfirmPasswordReset, ConfirmEmail](#serve-password-recovery) |
| Configure a provider | [Provider and browser-bound OAuth flows](#sign-in-with-a-provider) |
| Manage an existing session | [Rotate, Renew, Revoke](#rotate-and-revoke) |
| Read existing browser credentials | [NewAccessTokens, Verify, ParseRefreshToken, Matches](#credential-formats) |

### Credential formats

The `session` package supports GoForj's existing HS256 access tokens and opaque refresh cookies. `NewAccessTokens` takes the application's existing key. Generate at least 32 random bytes for a new deployment. `Verify` checks the signed credential. Use the store's `Authenticate` for the corresponding database session check.

`ParseRefreshToken` decodes the cookie, `SessionID` identifies its session, and `Matches` compares it with the stored SHA-256 digest. Keep the raw cookie out of logs and the database. [Credential example](session/example_test.go)

## Compatibility and development

This private module requires Go 1.25 or later, the minimum supported by the patched text dependency. Session conformance tests exercise SQLite, MySQL, and PostgreSQL with separate connection pools. The private generator integration and its acceptance checks are tracked in the [feature checklist](docs/feature-parity.md). [Generated-App upgrade test](integration/README.md)

Run `make test`, `make test-integration`, and `make vet`. Regenerate this README with `make generate` after changing the example or its documentation template.
