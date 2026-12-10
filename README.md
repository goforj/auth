<!-- Generated from docs/README.md.tmpl and the programs in examples/. Run make generate to update. -->
<a name="auth"></a>
<p align="center">
  <img src="docs/assets/logo.png" width="300" alt="GoForj auth, a Go gopher holding a key">
</p>
<p align="center">Password and provider sign-in for Go applications with their own user models and authorization rules.</p>
<p align="center">
  <a href="LICENSE"><img src="docs/assets/badges/license.svg" alt="MIT license"></a>
  <a href="go.mod"><img src="docs/assets/badges/go.svg" alt="Minimum Go version"></a>
  <img src="docs/assets/badges/status.svg" alt="Private preview">
  <a href="https://github.com/goforj/auth/actions/workflows/test.yml"><img src="docs/assets/badges/tests.svg" alt="Executed unit tests"></a>
  <a href="#development"><img src="docs/assets/badges/coverage.svg" alt="Unit statement coverage"></a>
</p>

<!-- goforj:navigation:start -->
<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#features">Features</a> ·
  <a href="#customization">Customization</a> ·
  <a href="#runnable-examples">Examples</a> ·
  <a href="#api-index">API</a>
</p>
<!-- goforj:navigation:end -->

## Quick Start

With Go 1.25 or later, a C compiler for the SQLite example, and Git access to this private repository, run a password sign-in from a fresh checkout.

```sh
git clone https://github.com/goforj/auth.git
cd auth
go run ./examples/browser-authentication
```

The program enrolls Alice in a temporary SQLite database. Signing in by email checks her password and creates a revocable session in the same transaction that records her successful login. Here, `open` returns the application's GORM connection and `idle` is its session inactivity timeout.

<a name="authenticate-an-account"></a>

<a name="api-login-newlocalauthentication"></a>
<a name="api-login-authenticate"></a>

### NewLocalAuthentication · Authenticate

```go
login := authgorm.NewLocalAuthentication(open, authgorm.DefaultLocalAccounts, auth.LoginPolicy{}).
	WithBrowserSessions(idle)
result, err := login.Authenticate(ctx, auth.LoginInput{
	Login: "alice@example.test", Password: "example-only password",
	UserAgent: client.UserAgent, IPAddress: client.IPAddress,
})
if err != nil {
	return err
}
fmt.Println("Signed in as", result.Username)
// Signed in as alice
```

The program signs an access token for that session and sends the issued cookies to a protected `GET /me` route. It prints `Profile response: Alice`, rotates the refresh credential, and verifies that revocation takes effect on the next request. [Complete program](examples/browser-authentication/main.go)

### Install in an existing application

Configure Git access to the private repository and include `github.com/goforj/auth` in your Go environment's `GOPRIVATE` patterns. Add the module from the directory containing your application's `go.mod`.

```sh
go get github.com/goforj/auth
```

All packages below ship in that module. The password policy, principal, and credential packages work independently of GORM or the GoForj generator.

## Features

<table>
<thead><tr><th align="left">Feature</th><th align="left">What you get</th></tr></thead>
<tbody>
<tr><td><img src="docs/assets/badges/identity.svg" width="22" height="22" alt="" align="absmiddle"> <strong>Local accounts</strong></td><td>Sign in by username or email with account lockout and per-login/IP throttling. Enroll with the stock schema or claim an invitation while creating a member.</td></tr>
<tr><td><img src="docs/assets/badges/session.svg" width="22" height="22" alt="" align="absmiddle"> <strong>Browser sessions</strong></td><td>Use signed access cookies and rotating refresh credentials. A protected request checks the stored session and current account eligibility.</td></tr>
<tr><td><img src="docs/assets/badges/mail.svg" width="22" height="22" alt="" align="absmiddle"> <strong>Account recovery</strong></td><td>Deliver password resets and email verification links through your mailer. A successful reset revokes the account's sessions.</td></tr>
<tr><td><img src="docs/assets/badges/link.svg" width="22" height="22" alt="" align="absmiddle"> <strong>Provider sign-in</strong></td><td>Use GitHub, Google, Microsoft, Apple, or your own provider. Link an external identity to an existing account through an authenticated session.</td></tr>
</tbody>
</table>

| Package | When to use it |
| --- | --- |
| [auth](principal.go) | Set a password or login policy and read the verified principal from a request context. |
| [authgorm](authgorm) | Enroll and authenticate accounts, issue recovery grants, or manage OAuth flows using your own GORM connection. |
| [authweb](authweb) | Mount login and recovery handlers, protect a standard HTTP handler, and read or write browser cookies. |
| [oauth](oauth) | Configure a built-in provider or supply an implementation of the provider interface. |
| [session](session) · [gormsession](session/gormsession) | Sign and verify access credentials, rotate refresh credentials, and store or revoke sessions directly. |

<a name="serve-password-recovery"></a>

### Password recovery and email verification

Bind your account lookup and mail delivery to `authgorm.NewGrants`. Delivery runs after the grant commits. A reset request returns the same public success response for an unknown login, an accepted request, and a delivery failure. A successful reset consumes the grant, replaces the password, and revokes outstanding sessions in one transaction. Mount the request, reset, and verification handlers independently. In a standard HTTP handler, pass `authweb.JSON(w, r)` to adapt the request and response. [Grant service](authgorm/grants.go) · [HTTP handlers](authweb/recovery.go) · [Grant migration](authgorm/migrations/README.md)

<a name="sign-in-with-a-provider"></a>

### Provider sign-in and identity linking

Browser OAuth flows bind the callback to the browser that started sign-in. The provider name and subject identify the external account across email changes. If a provider returns an email already used by a local account, the user signs in to that account and explicitly links the provider. Your app decides whether a new identity may enroll. [Provider interface](oauth/provider.go) · [Begin a flow](authgorm/oauth_state.go) · [Complete a flow](authgorm/oauth_identity.go)

<a name="customize-a-generated-app"></a>

## Customization

| What you want to change | Where it belongs |
| --- | --- |
| Add a profile field, a required organization, or a different account table | In your Project's model and migrations. Supply account bindings that read and update your columns using the transaction the service passes in. [Working members model and bindings](integration/testdata/custommembers/internal/members) |
| Require an invitation, disable signup, or send branded mail | In the App provider at `app/auth.go` or `app/<name>/auth.go`. Apps sharing a database can choose different signup policies. [Invitation-only App provider](integration/testdata/custommembers/app/auth.go) |
| Replace one endpoint or change its middleware | Edit the App's `auth_routes.go`. The private generator preserves that file on subsequent renders. [Route ownership](integration/README.md#app-owned-routes-and-api-metadata) |
| Decide who can edit a resource | Read the verified account ID from the request context. Load roles, memberships, and the resource in your own authorization code. [Request principal](principal.go) |

Existing Projects keep their migration history. Apply the forward SQL for the database you use before enabling the corresponding grant or browser-session behavior. SQLite, MySQL, and PostgreSQL have separate migration inputs. Apps sharing one physical auth schema designate a single migration owner. [Grant migrations](authgorm/migrations/README.md) · [Browser session rollout](authgorm/migrations/browser-sessions.md) · [Multi-App ownership](integration/README.md#multi-app-schema-ownership)

### Upgrade or keep a local copy

For a module upgrade, select a revision with `go get github.com/goforj/auth@<revision>`. Your models, migrations, and App providers stay in your repository. For changes to credential or session behavior inside the library, copy the chosen revision to `third_party/goforj-auth`, retain its module declaration, and select the copy from the Project root.

```sh
go mod edit -replace=github.com/goforj/auth=./third_party/goforj-auth
```

Record the upstream revision alongside the copy. To return to upstream, run `go mod edit -dropreplace=github.com/goforj/auth` and select the desired revision. [Private generator adoption and upgrade checks](integration/README.md)

## Runnable Examples

From the repository root, run any example against its own temporary SQLite database. Each runs locally without a provider account or a mail server.

```sh
# Enroll, sign in, serve a protected profile, refresh, and revoke.
go run ./examples/browser-authentication

# Claim an invitation and insert a member with a required organization.
go run ./examples/invited-member

# Create, authenticate, rotate, and revoke a session directly.
go run ./examples/browser-session
```

## API Index

| Category | Functions |
| ---: | :--- |
| **Password login** | [NewLocalAuthentication](#api-login-newlocalauthentication) · [Authenticate](#api-login-authenticate) |
| **Enrollment** | [CreateLocal](#api-enroll-createlocal) |
| **Browser authentication** | [NewBrowserAuthentication](#api-protected-newbrowserauthentication) · [FromContext](#api-protected-fromcontext) |
| **HTTP middleware** | [Protect](#api-middleware-protect) · [ProfileFromContext](#api-middleware-profilefromcontext) |
| **Session storage** | [Create](#api-open-create) · [Sign](#api-open-sign) · [Authenticate](#api-open-authenticate) |
| **Session lifecycle** | [Rotate](#api-rotate-rotate) · [Revoke](#api-rotate-revoke) |

## Enrollment

<a name="enroll-a-member-with-a-custom-schema"></a>

<a name="api-enroll-createlocal"></a>

### CreateLocal

Use `authgorm.CreateAccount` for the stock users table. If a member must belong to an organization, pass a creation function that claims the invitation and inserts the member using the same transaction. A failed insert rolls back the claim. [Invitation program](examples/invited-member/main.go) · [Account binding contract tests](authgorm/accounttest/README.md)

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
if err != nil {
	return err
}
var created member
if err := db.First(&created, id).Error; err != nil {
	return err
}
fmt.Printf("Member %d belongs to organization %d\n", created.ID, created.OrganizationID)
// Member 1 belongs to organization 42
```

## Protected requests

<a name="authenticate-a-protected-request"></a>

<a name="api-protected-newbrowserauthentication"></a>
<a name="api-protected-fromcontext"></a>

### NewBrowserAuthentication · FromContext

Pass both cookie values to `Authenticate`. It verifies the session and returns the account ID for downstream handlers. If you call it directly, write any returned `verified.Tokens` with `authweb.Cookies.Write`. Use a persistent signing key shared by replicas that serve the same browser sessions.

```go
browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer,
	authgorm.BrowserPolicy{AccessTTL: accessTTL, SessionTTL: 24 * time.Hour, IdleTTL: idle})
verified, err := browser.Authenticate(ctx, access, refresh, client)
if err != nil {
	return err
}
principal, _ := auth.FromContext(verified.Context(ctx))
fmt.Println("Verified account", principal.AccountID)
// Verified account 1
```

<a name="protect-a-standard-http-handler"></a>

<a name="api-middleware-protect"></a>
<a name="api-middleware-profilefromcontext"></a>

### Protect · ProfileFromContext

The standard HTTP middleware writes cookie changes before invoking the handler. Supply a resolver for the client address that matches your deployment's proxy policy. The handler receives the public profile you selected when binding the browser account adapter.

```go
protect := authweb.Protect(cookies, browser.Authenticate, directClient)
mux := http.NewServeMux()
mux.Handle("GET /me", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	profile, _ := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
	fmt.Fprintln(w, profile.DisplayName)
})))
```

## Session storage

<a name="work-with-session-storage-directly"></a>
<a name="create-and-authenticate"></a>

<a name="api-open-create"></a>
<a name="api-open-sign"></a>
<a name="api-open-authenticate"></a>

### Create · Sign · Authenticate

Use the underlying session store when your application already verifies account credentials and eligibility. This example opens a session for account 42 and verifies the signed credential against its stored row. [Session storage program](examples/browser-session/main.go)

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

<a name="rotate-and-revoke"></a>

<a name="api-rotate-rotate"></a>
<a name="api-rotate-revoke"></a>

### Rotate · Revoke

Rotation succeeds only while the supplied refresh credential is current. Use `Renew` to extend an active session while keeping its current credential. An inactive session returns `gormsession.ErrInactive`. Revocation takes effect across App instances using the same database on the next authentication read.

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

<a name="credential-formats"></a>

Existing GoForj HS256 access tokens and opaque refresh cookies are supported. Keep the signing key when upgrading and use at least 32 random bytes for a new deployment. Store only the refresh digest. [Refresh credential example](session/example_test.go)

<a name="compatibility-and-development"></a>

## Development

```sh
make test              # Run unit tests and verify runnable example output.
make test-integration  # Exercise the GORM adapters with SQLite.
make vet               # Check the root Go module.
make test-coverage     # Report unit and storage package coverage.
make generate          # Rebuild this page and its summary badges.
make check-generated   # Check the generated files against their sources.
```

The header counts passing top-level tests and Go examples and measures statement coverage across the root, authweb, oauth, and session packages. The SQL matrix runs the same storage contracts against SQLite, MySQL, and PostgreSQL. Separate CI jobs exercise a generated Project and its browser before and after a module upgrade. [SQL matrix](.github/workflows/sql-sessions.yml) · [Generated Project tests](.github/workflows/generated-auth.yml) · [Feature checklist](docs/feature-parity.md)
