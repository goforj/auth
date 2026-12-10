<!-- Generated from docs/README.md.tmpl and the programs in examples/. Run make generate to update. -->
<a name="auth"></a>
<p align="center">
  <img src="docs/assets/logo.png" width="300" alt="GoForj auth, a Go gopher holding a key">
</p>
<p align="center">Password and provider sign-in for Go applications with their own user models.</p>
<p align="center">
  <a href="go.mod"><img src="docs/assets/badges/go.svg" alt="Minimum Go version"></a>
  <a href="LICENSE"><img src="docs/assets/badges/license.svg" alt="MIT license"></a>
</p>

<!-- goforj:navigation:start -->
<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#customization">Your user model</a> ·
  <a href="#runnable-examples">Examples</a> ·
  <a href="#api-index">API</a> ·
  <a href="docs/generated-projects.md">Generated Projects</a>
</p>
<!-- goforj:navigation:end -->

Your application owns the user table, migrations, public profile, and authorization rules. Auth checks credentials and manages sessions through your GORM connection to SQLite, MySQL, or PostgreSQL. Use the HTTP adapters with an ordinary Go router, or adopt the module in an existing generated Project. [Generated Project guide](docs/generated-projects.md)

## Quick Start

Sign Alice in, read her profile, and log out. This example runs in process with temporary SQLite storage. You need Git access to the private repository, Go 1.25 or later, and a C compiler.

```sh
git clone https://github.com/goforj/auth.git
cd auth
go run ./examples/browser-authentication
```

```text
GET /me 401
POST /login 200
Signed in as alice
GET /me 200
Profile: Alice
POST /logout 204
GET /me 401
```

The last request sends the same cookies that opened the profile. It gets a 401 because logout revoked the stored session. [Complete HTTP example](examples/browser-authentication/main.go)

<a name="protect-a-standard-http-handler"></a>
<a name="authenticate-a-protected-request"></a>

<a name="api-middleware-protect"></a>
<a name="api-middleware-profilefromcontext"></a>

<a name="api-protected-newbrowserauthentication"></a>
<a name="api-protected-protect"></a>
<a name="api-protected-profilefromcontext"></a>

### NewBrowserAuthentication · Protect · ProfileFromContext

Mount the profile route on your mux. Here `open` returns the application's database, `signer` uses its access-token key, and `directClient` reads the HTTP peer address. The middleware checks both the session and the account before the handler sees the profile. Configure your own trusted client-address resolver behind a proxy.

```go
browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer,
	authgorm.BrowserPolicy{AccessTTL: accessTTL, SessionTTL: 24 * time.Hour, IdleTTL: idle})
protect := authweb.Protect(cookies, browser.Authenticate, directClient)
mux.Handle("GET /me", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	profile, _ := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
	fmt.Fprintln(w, profile.DisplayName)
})))
```

### Use it in your application

1. Give Git read access to the repository and include `github.com/goforj/auth` in your Go environment's `GOPRIVATE` patterns. From your module directory, install the library.

   ```sh
   go get github.com/goforj/auth
   ```

2. Prepare the schema for the services you use. For password login and protected browser routes, the SQLite example defines `users`, `auth_login_attempts`, and `auth_sessions`. The library never runs migrations at startup. The SQL under `authgorm/migrations` upgrades existing tables. Start a new database with application-owned migrations. [Complete starter schema for SQLite](examples/browser-authentication/schema.sql) · [Browser tracking rollout](authgorm/migrations/browser-sessions.md)
3. Construct the login and browser services once. Use `session.NewAccessTokens` with a persistent key shared by replicas serving the same sessions. For a new deployment, generate at least 32 random bytes. Mount login, protected routes, and logout with the same `authweb.Cookies` configuration. Its defaults are host-only, Secure, HttpOnly, SameSite=Lax cookies named `auth_access` and `auth_refresh`. [Login and cookie issuance](#api-login-authenticate) · [Logout](#api-middleware-revoke)

<a name="features"></a>

## Choose an entry point

| Task | Start here |
| --- | --- |
| <img src="docs/assets/badges/identity.svg" width="22" height="22" alt="" align="absmiddle"> Sign users in and serve a profile | Use [authgorm](authgorm) for the database operations and [authweb](authweb) for HTTP. The [root package](principal.go) supplies the principal, password rules, and lockout policy. |
| <img src="docs/assets/badges/mail.svg" width="22" height="22" alt="" align="absmiddle"> Reset a password or verify an email address | Use `authgorm.NewGrants` with your account binding and your mailer. [Recovery example](#api-reset-newgrants) |
| <img src="docs/assets/badges/link.svg" width="22" height="22" alt="" align="absmiddle"> Let users sign in with or link an external account | Use [oauth](oauth) for GitHub, Google, Microsoft, Apple, or a custom provider, and `authgorm.NewOAuth` to manage browser flows. [Linking example](#api-provider-begin) |
| <img src="docs/assets/badges/session.svg" width="22" height="22" alt="" align="absmiddle"> Integrate an existing credential checker with revocable sessions | Use [session](session) for signed access and opaque refresh credentials, and [gormsession](session/gormsession) for conditional rotation and revocation. [Session storage example](examples/browser-session/main.go) |

## Customization

To add a profile field such as `Timezone`, edit your user model and add an application migration. The stock bindings update individual authentication columns. To expose the field through a protected handler, return your own public profile from `BrowserAccounts[Profile]`. A handler can read the account ID with `auth.FromContext(r.Context())` and check it against the resource owner or organization membership. [Browser account contract](authgorm/browser.go)

<a name="enroll-a-member-with-a-custom-schema"></a>

<a name="api-enroll-createlocal"></a>

### CreateLocal

For an invitation-only app, the organization can come from the invitation itself. Pass a creation function to `CreateLocal`. Auth validates and hashes the password before opening the transaction. Your function claims the invitation and inserts the member with the same `tx`, so a failed insert leaves the invitation usable. The stock `users` schema can use `authgorm.CreateAccount` directly. [Runnable invitation example](examples/invited-member/main.go)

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

For an existing `members` table with renamed fields, bind each service you need. The working members example maps `Handle` to the login name and `Secret` to the password hash. Its local-login binding guards the observed password and eligibility on sign-in. Its recovery and OAuth bindings lock the same member row. Use the supplied transaction and update only the authentication columns so that a concurrent organization transfer survives a login. [Model](integration/testdata/custommembers/internal/members/member.go) · [Bindings](integration/testdata/custommembers/internal/members/accounts.go) · [Reusable adapter tests](authgorm/accounttest/README.md)

<a name="customize-a-generated-app"></a>

**In a generated Project**, edit the App's `auth.go` to select the bindings, signup policy, and mailer. Edit `auth_routes.go` to replace an endpoint. Keep migrations in the owning Project. You can upgrade the module independently or select a local copy with Go's `replace` directive. [File locations, first adoption, and upgrades](docs/generated-projects.md)

## Runnable Examples

From the repository root, run the workflow you want to try. All five use local SQLite. Recovery uses an in-process mailbox and provider linking uses an in-process provider.

```sh
go run ./examples/browser-authentication   # Sign in, read a profile, and log out over HTTP.
go run ./examples/invited-member           # Create a member with a required organization.
go run ./examples/password-recovery        # Reset a password and check the old session.
go run ./examples/provider-sign-in         # Link a provider, then sign in with that identity.
go run ./examples/browser-session          # Create, rotate, and revoke a session directly.
```

## API Index

| Category | Functions |
| ---: | :--- |
| **HTTP** | [NewBrowserAuthentication](#api-protected-newbrowserauthentication) · [Protect](#api-protected-protect) · [ProfileFromContext](#api-protected-profilefromcontext) |
| **Password login** | [NewLocalAuthentication](#api-login-newlocalauthentication) · [Authenticate](#api-login-authenticate) · [Sign](#api-login-sign) |
| **Login response** | [Login](#api-http-login-login) · [Write](#api-http-login-write) |
| **Logout** | [FromContext](#api-middleware-fromcontext) · [Revoke](#api-middleware-revoke) · [Clear](#api-middleware-clear) |
| **Enrollment** | [CreateLocal](#api-enroll-createlocal) |
| **Recovery** | [NewGrants](#api-reset-newgrants) · [RequestPasswordReset](#api-reset-requestpasswordreset) · [ResetPassword](#api-reset-resetpassword) |
| **Provider redirect** | [Begin](#api-provider-begin) |
| **Provider callback** | [Complete](#api-callback-complete) |

## Password login and logout

<a name="authenticate-an-account"></a>

<a name="api-login-newlocalauthentication"></a>
<a name="api-login-authenticate"></a>
<a name="api-login-sign"></a>

### NewLocalAuthentication · Authenticate · Sign

The stock binding looks up a user by username or email. A successful login commits the account update and session together. Use the returned account and session IDs to sign a short-lived access token. The refresh credential expires with the stored session. This app returns just the username in the login response.

```go
login := authgorm.NewLocalAuthentication(open, authgorm.DefaultLocalAccounts, auth.LoginPolicy{}).
	WithBrowserSessions(idle)
authenticate := func(ctx context.Context, input auth.LoginInput) (string, authweb.SessionTokens, error) {
	result, err := login.Authenticate(ctx, input)
	if err != nil {
		return "", authweb.SessionTokens{}, err
	}
	expires := time.Now().Add(accessTTL)
	access, err := signer.Sign(session.Access{
		AccountID: result.AccountID, SessionID: result.Refresh.SessionID(),
		Username: result.Username, ExpiresAt: expires,
	})
	if err != nil {
		return "", authweb.SessionTokens{}, err
	}
	return result.Username, authweb.SessionTokens{
		AccessToken: access, AccessExpiresAt: expires,
		RefreshToken: result.Refresh.Encode(), RefreshExpiresAt: result.ExpiresAt,
	}, nil
}
```

<a name="api-http-login-login"></a>
<a name="api-http-login-write"></a>

### Login · Write

The HTTP adapter reads the JSON login request and calls the authentication function above. It sets cookies only after successful authentication. Invalid credentials produce a 401, account lockout a 423, and login throttling a 429. [Login handler](authweb/local.go)

```go
mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
	client := directClient(r)
	err := authweb.Login(authweb.JSON(w, r), auth.GrantClient(client), authenticate,
		func(pair authweb.SessionTokens) { cookies.Write(w, pair) },
		func() { cookies.Clear(w) })
	if err != nil {
		log.Print("could not write login response")
	}
})
```

<a name="api-protected-fromcontext"></a>
<a name="api-rotate-revoke"></a>

<a name="api-middleware-fromcontext"></a>
<a name="api-middleware-revoke"></a>
<a name="api-middleware-clear"></a>

### FromContext · Revoke · Clear

Behind `Protect`, the principal identifies the account and this browser's session. Revoke that session before clearing the cookies. Other sessions for the account stay signed in.

```go
sessions := gormsession.New(open, idle)
mux.Handle("POST /logout", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	if err := sessions.Revoke(r.Context(), principal.AccountID, principal.SessionID); err != nil {
		http.Error(w, "logout unavailable", http.StatusInternalServerError)
		return
	}
	cookies.Clear(w)
	w.WriteHeader(http.StatusNoContent)
})))
```

## Recovery and verification

<a name="serve-password-recovery"></a>

<a name="api-reset-newgrants"></a>
<a name="api-reset-requestpasswordreset"></a>
<a name="api-reset-resetpassword"></a>

### NewGrants · RequestPasswordReset · ResetPassword

A reset spans two requests. The first takes a login and sends a link through the application's mailer after the grant commits. The second takes the token from that link and the new password. The example's mailbox stands in for Alice's inbox. A successful reset consumes the grant, changes the password, and revokes her sessions in one transaction. [Password recovery example](examples/password-recovery/main.go)

```go
grants := authgorm.NewGrants(open, authgorm.DefaultGrantAccounts, passwords, mail, authgorm.GrantOptions{})
request, err := grants.RequestPasswordReset(ctx, "alice@example.test", auth.GrantClient{})
if err != nil {
	return err
}
if request.DeliveryError != nil {
	return request.DeliveryError
}
// The recipient submits the token from the email alongside the replacement password.
if err := grants.ResetPassword(ctx, mail.token.Encode(), "replacement example password"); err != nil {
	return err
}
fmt.Println("Password reset completed")
// Password reset completed
```

For a public reset endpoint, mount `authweb.RequestPasswordReset`. It gives the caller the same success response for an unknown login, an accepted request, or a delivery failure. Keep delivery errors in application diagnostics. For address verification, issue a grant with `RequestEmailVerification` and consume it with `VerifyEmail`. Use `ChangeEmail`, or `ChangeEmailTx` inside a profile update, to invalidate grants issued to the old address. [HTTP handlers](authweb/recovery.go) · [Grant migration and rollout](authgorm/migrations/README.md)

## Provider sign-in and linking

<a name="sign-in-with-a-provider"></a>

<a name="api-provider-begin"></a>

### Begin

Configure `authgorm.NewOAuth` with the App's ID, callback URL, and account binding. To connect a provider to an existing account, start the flow from a protected route and pass its principal. Send the browser to `start.AuthorizationURL` and keep `start.BrowserBinding` in an HttpOnly cookie for the callback. [Working provider link](examples/provider-sign-in/main.go)

```go
start, err := flows.Begin(ctx, provider, authgorm.OAuthStartInput{
	Link: &principal, RedirectTo: "/account/connections",
})
if err != nil {
	return err
}
```

<a name="api-callback-complete"></a>

### Complete

For a query callback, read the returned state and code, recover the binding cookie, and verify the current session again when linking. The library consumes state once. It associates the provider's stable subject with the local account. The example links the external subject and keeps the original browser session. [Built-in clients](oauth/providers.go) · [Apple client](oauth/apple.go) · [Form POST continuation](authweb/oauth_form_post.go)

```go
result, err := flows.Complete(ctx, provider, authgorm.OAuthCompleteInput{
	State: callback.URL.Query().Get("state"), Code: callback.URL.Query().Get("code"),
	BrowserBinding: binding.Value,
	Principal:      auth.Principal{AccountID: active.UserID, SessionID: active.ID},
})
if err != nil {
	return err
}
```

For **sign-in**, leave `Link` unset in `Begin`. An already-linked subject can sign in with public signup closed. To admit new subjects, set `OAuthOptions.AllowSignup` and supply an account binding that can create them. An email collision requires an explicit link. On a successful sign-in, use `result.Login` to sign the access token and write both cookies as in password login. For a link completion, keep the existing session. [Provider sign-in example](examples/provider-sign-in/main.go) · [Issuing login cookies](#api-login-sign)

Apple defaults to a cross-site form POST. Read state and code from the form and use `authweb.ContinueOAuthFormPost` with your registered local callback path so SameSite=Lax session cookies participate on the same-site continuation. Complete the usual state, browser-binding, and session checks on that request. [Apple callback handling](authweb/oauth_form_post.go)

<a name="work-with-session-storage-directly"></a>
<a name="create-and-authenticate"></a>
<a name="rotate-and-revoke"></a>
<a name="credential-formats"></a>

<a name="api-open-authenticate"></a>
<a name="api-open-create"></a>
<a name="api-open-sign"></a>
<a name="api-rotate-rotate"></a>

## Working directly with sessions

When your application already verifies credentials, `gormsession.Store.Create` can issue a session for its verified account ID. `Rotate` replaces the stored refresh digest only if the presented credential is current. `Revoke` takes effect on the next authentication read across replicas sharing that database. At this level your application checks current account eligibility. [Runnable storage example](examples/browser-session/main.go) · [Refresh credential format](session/example_test.go)

<a name="compatibility-and-development"></a>

## Development

```sh
make test              # Unit tests and runnable example output.
make test-integration  # GORM adapters against SQLite.
make test-coverage     # Statement coverage by package, including both database adapters.
make vet
make generate          # Regenerate this README from the template and example programs.
make check-generated
```

CI also runs the SQL contracts against MySQL and PostgreSQL and checks browser continuity when a generated Project changes module revisions. [Test runs](https://github.com/goforj/auth/actions/workflows/test.yml) · [Database runs](https://github.com/goforj/auth/actions/workflows/sql-sessions.yml) · [Generated Project runs](https://github.com/goforj/auth/actions/workflows/generated-auth.yml)
