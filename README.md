<!-- Generated from docs/README.md.tmpl and the programs in examples/. -->
<p align="center">
  <img src="docs/assets/logo.png" width="260" alt="GoForj auth">
</p>
<p align="center">Password and OAuth sign-in for Go, with your own account schema and signup flow.</p>
<p align="center">
  <a href="go.mod"><img src="docs/assets/badges/go.svg" alt="Minimum Go version"></a>
  <a href="LICENSE"><img src="docs/assets/badges/license.svg" alt="MIT license"></a>
</p>

<!-- goforj:navigation:start -->
<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#customization">Customization</a> ·
  <a href="#runnable-examples">Examples</a> ·
  <a href="#api-index">API index</a> ·
  <a href="docs/generated-projects.md">Generated Projects</a>
</p>
<!-- goforj:navigation:end -->

Keep your account model, migrations, and signup rules. Auth handles password checks, session rotation, recovery, and provider sign-in. Use [GoForj ORM](integration/nativeorm/README.md) or GORM with SQLite, MySQL, or PostgreSQL. PostgreSQL also supports `database/sql`.

## Quick start

### GoForj ORM

For the complete GoForj HTTP and CLI integration, see [application auth](authapp).

Pass your App's existing `orm.DB` and its dialect to the [native store](integration/nativeorm/README.md). Check the [required schema](integration/nativeorm/README.md#prepare-the-schema) before using the store with an existing App.

```go
store := ormauth.New(db, orm.SQLite)
browser := auth.NewBrowser(store, signer)
```

The native adapters use distinct package names: `ormauth` for authentication and `ormsession` for sessions. Your App can pass the same `orm.DB` transaction to authentication and authorization adapters. Auth has no dependency on an authorization library.

[Run the browser example](integration/nativeorm/browser_test.go) or [enroll an account in an App transaction](integration/nativeorm/transaction_test.go).

<a name="api-web-login-login"></a>

<a name="api-web-login-newbrowser"></a><a name="api-web-login-loginwithcookies"></a>

### NewBrowser · LoginWithCookies

Use the same [GoForj Web routes](examples/goforj-web/main.go) with GORM or PostgreSQL. Pass `authgorm.New(db)` or `authsql.Postgres(pool)` and your access signer to the router. A successful login sets two cookies and returns the username.

```go
browser := auth.NewBrowser(store, signer).WithIdleTimeout(30 * time.Minute)
router.POST("/login", func(c web.Context) error {
	client := auth.GrantClient{UserAgent: c.Header("User-Agent"), IPAddress: c.RealIP()}
	return authweb.LoginWithCookies(c, cookies, client, browser.Login)
})
```

The example starts a temporary HTTPS server, signs in as Alice, refreshes the session, reads her profile, then retries the old cookies after logout. It requires Go 1.26+ and a C compiler.

```sh
git clone https://github.com/goforj/auth.git
cd auth
go -C examples/goforj-web run .
```

```text
Incorrect password: 401
Signed in: 200 alice
Refreshed: 204
Profile: 200 alice
Signed out: 204
Old cookies: 401
```

[Copy the example into your own module](docs/standalone.md) or [switch stores](docs/standalone.md#choose-persistence-outside-the-router). The demo uses [in-memory SQLite and a temporary signing key](examples/goforj-web/setup.go).

Return a [custom profile](#api-profile-login-authenticatebrowser) from your callback. For custom cookie handling, call [`authweb.Login`](authweb/local.go) directly. For a standard-library server, the [net/http example](examples/browser-authentication/main.go) also shows a protected profile route, cookie refresh, and logout.

<a name="customization"></a>
<a name="use-your-own-user-model"></a>

## Customize your accounts and flows

| What you want | Where to change it |
| --- | --- |
| Add an organization or a profile field | Add it to your model and migration. The members app returns `organization_id` from its own profile route. [Member model](integration/testdata/custommembers/internal/members/member.go) · [Profile route](integration/testdata/custommembers/internal/members/controller.go) |
| Use an existing account table | Supply account adapters for password login, recovery, and OAuth as needed. The members example maps `handle` to username and `address` to email. [Members adapters](integration/testdata/custommembers/internal/members/accounts.go) · [Adapter contract tests](authgorm/accounttest/README.md) |
| Use PostgreSQL without GORM | [Choose a store](docs/adapters.md#choose-a-store) and keep the same handlers. [Standalone PostgreSQL tests](integration/rawlogin/login_test.go) |
| Enforce membership across workflows | Override [`SessionOwner`](docs/adapters.md#use-a-project-account-directory) once for the stores you derive from that binding. |
| Replace a generated route | Register your handler and middleware in `app/auth_routes.go`. [App-owned routes](integration/README.md#app-owned-routes-and-api-metadata) |
| Send branded recovery emails | Implement `GrantDelivery` to send reset and verification links through your mailer. [Delivery interface](grants.go) · [Custom delivery](integration/testdata/custommembers/app/auth.go) |
| Accept an API key alongside browser sessions | Verify the key in your App and pass the account ID to the [same handler](docs/sessionless.md). |
| Issue a session after your own sign-in flow | Pass the verified account ID to the session store. [Runnable session example](examples/browser-session/main.go) |

<a name="api-audit-localaccounts-completelogin"></a>

### LocalAccounts.CompleteLogin

Record each successful sign-in in the same transaction as the session. The [GORM example](examples/login-audit/main.go) wraps one account method. The [PostgreSQL example](integration/rawlogin/login_test.go) does the same with `database/sql`.

The adapter embeds `LocalAccounts` and overrides only `CompleteLogin`. Your existing account lookup and lockout rules still apply. If either the audit insert or the session insert fails, both roll back.

<details>
<summary>See the override and standalone wiring</summary>

```go
// withAudit wraps the App's existing binding so each operation retains its own database handle.
func withAudit(bind func(*gorm.DB) authgorm.LocalAccounts) func(*gorm.DB) authgorm.LocalAccounts {
	return func(tx *gorm.DB) authgorm.LocalAccounts {
		return auditedAccounts{bind(tx), tx}
	}
}

// auditedAccounts extends the adapter bound to this operation.
type auditedAccounts struct {
	authgorm.LocalAccounts
	tx *gorm.DB
}

// CompleteLogin records a sign-in only after the account passes the final credential check.
func (a auditedAccounts) CompleteLogin(ctx context.Context, user auth.Credential, now time.Time) (bool, error) {
	ok, err := a.LocalAccounts.CompleteLogin(ctx, user, now)
	if err != nil || !ok {
		return false, err
	}
	err = a.tx.WithContext(ctx).Exec(
		"INSERT INTO login_events (user_id, signed_in_at) VALUES (?, ?)", user.ID, now,
	).Error
	return err == nil, err
}
```

In a standalone Go service, wrap the stock binding when you construct the authenticator. [Run the example](examples/login-audit/main.go)

```go
bind := withAudit(authgorm.DefaultLocalAccounts)
login := authgorm.NewLocalAuthentication(open, bind, auth.LoginPolicy{})
```

</details>

<a name="api-profile-login-authenticatebrowser"></a>

### AuthenticateBrowser

To return a Project profile, load it after the session insert using the supplied transaction. A failed query or signature rolls back the login and its audit record. Publish the profile only after the call succeeds.

<details>
<summary>See the typed callback</summary>

```go
// profile selects the fields this App returns at login.
type profile struct {
	Username string `json:"username"`
}

// profileLogin returns a callback suitable for LoginHandler or LoginWithCookies.
func profileLogin(login *authgorm.LocalAuthentication, signer authgorm.AccessCredentials) func(context.Context, auth.LoginInput) (profile, session.TokenPair, error) {
	return func(ctx context.Context, input auth.LoginInput) (profile, session.TokenPair, error) {
		var member profile
		prepare := func(tx *gorm.DB, principal auth.Principal) error {
			return tx.Table("users").Select("username").Where("id = ?", principal.AccountID).Take(&member).Error
		}
		_, tokens, err := login.AuthenticateBrowser(ctx, input, signer, 15*time.Minute, prepare)
		if err != nil {
			return profile{}, session.TokenPair{}, err
		}
		return member, tokens, nil
	}
}
```

</details>

<a name="api-enroll-newenrollment"></a><a name="api-enroll-createlocal"></a>

### NewEnrollment · CreateLocal

For invitation-only signup, pass your insert to `CreateLocal`. Auth hashes the password. The callback claims the invitation and writes its organization ID on the member in the same transaction. A failed insert leaves the invitation usable. [Runnable invitation example](examples/invited-member/main.go)

```go
enrollment := authgorm.NewEnrollment(open, auth.PasswordPolicy{MinLength: 12})
credentials := auth.LocalCredentials{Email: invite.Email, Password: "example-only password"}
id, err := enrollment.CreateLocal(ctx, credentials, proof.createMember)
if err != nil {
	return err
}
```

### Wire an existing members table

In a [Project using the prototype renderer](docs/generated-projects.md), select the adapters in `app/auth.go`. This App closes public signup and uses its own recovery mailer. Existing members can still sign in and reset their passwords. [Complete App wiring](integration/testdata/custommembers/app/auth.go)

```go
bindings := members.BindAccounts(connections.Default)
bindings.AllowSignup = false
return auth.NewServiceWithBindings(bindings, dependencies, brandedDelivery{}), nil
```

The adapters use `int64` account IDs. [Map public UUIDs and scope logins by organization](docs/account-identifiers.md). Your Project owns its migrations, including the session and recovery tables required by the GORM services. Rerendering preserves your account model, App wiring, and applied migrations. [Upgrade the module or maintain a local copy](docs/generated-projects.md#upgrade-the-module)

## Install in your app

Use Go 1.25 or later. Choose the command for your App. Each driver brings in the core module.

| App | Install |
| --- | --- |
| Custom storage or handler tests | `go get github.com/goforj/auth` |
| GoForj ORM with Go 1.27 or later | `go get github.com/goforj/auth/ormauth` |
| GORM | `go get github.com/goforj/auth/authgorm` |
| PostgreSQL with `database/sql` | `go get github.com/goforj/auth/authsql` |
| PostgreSQL with provider sign-in | `go get github.com/goforj/auth/oauthflow/oauthsql` |

Already using auth? [Upgrade the core and drivers together](docs/adapters.md#upgrade-from-the-single-module). Existing import paths stay the same.

Apply the [browser and lifetime migrations](docs/adapters.md#migrate-the-session-table) before using `auth.NewBrowser`. Keep the [signing key](examples/internal/demo/tokens.go) stable across replicas. Existing GORM entry points keep their original schema requirements.

[Deployment defaults, troubleshooting, and key rotation](docs/operations.md)

## Runnable examples

Run `go -C examples/acting-as run .` to try a handler without a database. Substitute any directory below to run another example. The programs run offline after Go downloads their dependencies.

- Test a [handler as a signed-in user](examples/acting-as/main.go) or [record sign-ins in an audit table](examples/login-audit/main.go).
- Sign in with [GoForj Web](examples/goforj-web/main.go) or [net/http](examples/browser-authentication/main.go), then try the [browser session lifecycle](examples/browser-session/main.go).
- [Invite a member](examples/invited-member/main.go), [verify an email](examples/email-verification/main.go), or [reset a password](examples/password-recovery/main.go).
- [Configure provider clients](examples/provider-clients/main.go), [verify a Slack ID token](examples/slack-oidc/main.go), or [link a sign-in provider](examples/provider-sign-in/main.go).

## API index

| Category | Functions |
| ---: | :--- |
| **GoForj web** | [NewBrowser](#api-web-login-newbrowser) · [LoginWithCookies](#api-web-login-loginwithcookies) |
| **Handler tests** | [ActingAs](#api-acting-as-actingas) |
| **Account adapters** | [LocalAccounts.CompleteLogin](#api-audit-localaccounts-completelogin) · [AuthenticateBrowser](#api-profile-login-authenticatebrowser) |
| **Enrollment** | [NewEnrollment](#api-enroll-newenrollment) · [CreateLocal](#api-enroll-createlocal) |
| **Password login** | [NewLocalAuthentication](#api-login-newlocalauthentication) · [Authenticate](#api-login-authenticate) |
| **net/http routes** | [Protect](#api-http-routes-protect) · [LoginHandler](#api-http-routes-loginhandler) · [RefreshHandler](#api-http-routes-refreshhandler) · [LogoutHandler](#api-http-routes-logouthandler) |
| **Protected requests** | [ProfileFromContext](#api-protected-profilefromcontext) · [NewBrowserAuthentication](#api-browser-service-newbrowserauthentication) · [Authenticate](#api-browser-account-authenticate) · [PublicProfile](#api-browser-account-publicprofile) |
| **Recovery** | [NewGrants](#api-request-reset-newgrants) · [RequestPasswordReset](#api-request-reset-requestpasswordreset) · [ResetPassword](#api-reset-resetpassword) |
| **Email verification** | [RequestEmailVerification](#api-verify-email-requestemailverification) · [VerifyEmail](#api-verify-email-verifyemail) |
| **Provider accounts** | [NewOAuth](#api-oauth-newoauth) · [Begin](#api-begin-link-begin) · [CompleteBrowser](#api-provider-browser-completebrowser) · [WriteOAuthBinding](#api-write-binding-writeoauthbinding) · [TakeOAuthBinding](#api-take-binding-takeoauthbinding) · [Complete](#api-complete-link-complete) · [Identities](#api-connections-identities) · [Unlink](#api-unlink-unlink) |
| **Access credentials** | [NewAccessTokens](#api-signer-newaccesstokens) · [Sign](#api-access-sign) · [Store.Authenticate](#api-access-store-authenticate) |
| **Session storage** | [gormsession.New](#api-create-session-gormsession-new) · [Create](#api-create-session-create) · [Rotate](#api-rotate-rotate) · [Revoke](#api-rotate-revoke) |
| **Built-in OAuth clients** | [NewGitHub](#api-github-newgithub) · [NewGoogle](#api-google-newgoogle) · [NewMicrosoft](#api-microsoft-newmicrosoft) · [NewApple](#api-apple-newapple) · [NewGitLab](#api-gitlab-newgitlab) · [NewDiscord](#api-discord-newdiscord) · [NewLinkedIn](#api-linkedin-newlinkedin) · [NewFacebook](#api-facebook-newfacebook) |
| **OpenID Connect** | [NewOIDC](#api-slack-oidc-newoidc) |

## Password login

<a name="api-login-newlocalauthentication"></a><a name="api-login-authenticate"></a>

### NewLocalAuthentication · Authenticate

For existing GORM applications, users can sign in by email or username. A successful call returns the account ID and the committed session's refresh credential.

```go
login := authgorm.NewLocalAuthentication(open, authgorm.DefaultLocalAccounts, auth.LoginPolicy{})
input := auth.LoginInput{Login: account.Email, Password: account.Password}
signedIn, err := login.Authenticate(ctx, input)
if err != nil {
	return err
}
fmt.Println("Signed in as", signedIn.Username)
// Signed in as alice
```

## Test a protected handler

<a name="api-acting-as-actingas"></a>

### ActingAs

Use a fresh request to test a handler that reads `auth.FromContext`. The original request stays anonymous. This helper skips middleware and supplies no cookies or profile. [Handler and test requests](examples/acting-as/main.go)

```go
req := httptest.NewRequest(http.MethodGet, "/me", nil)
guest := httptest.NewRecorder()
profile(guest, req)
fmt.Println(guest.Code)
// 401

member := httptest.NewRecorder()
profile(member, authtest.ActingAs(req, 42))
fmt.Println(member.Code, member.Body.String())
// 200 Account 42
```

## Browser requests with GORM

<a name="api-http-routes-protect"></a><a name="api-http-routes-loginhandler"></a><a name="api-http-routes-refreshhandler"></a><a name="api-http-routes-logouthandler"></a>

### Protect · LoginHandler · RefreshHandler · LogoutHandler

Mount these routes on an `http.ServeMux`. Login returns the public profile you choose. Refresh rotates the cookie pair. Protect logout so it revokes the verified session before clearing cookies. [Runnable example](examples/browser-authentication/main.go)

```go
protect := authweb.Protect(cookies, browser.Authenticate, directClient)
mux.Handle("POST /login", authweb.LoginHandler(cookies, authenticate, directClient))
mux.Handle("GET /me", protect(http.HandlerFunc(showProfile)))
mux.Handle("POST /refresh", authweb.RefreshHandler(cookies, browser.Refresh, directClient))
mux.Handle("POST /logout", protect(authweb.LogoutHandler(cookies, sessions.Revoke)))
```

`authweb.Cookies{}` uses Secure, HttpOnly, SameSite=Lax cookies. Use HTTPS or set `AllowHTTP: true` for local HTTP development. Behind a reverse proxy, replace `directClient` with a resolver that trusts only your proxies.

<a name="api-protected-profilefromcontext"></a>

### ProfileFromContext

`Protect` puts your typed public profile on the request. For a handler that only needs the account and session IDs, use `auth.FromContext(r.Context())`.

```go
func showProfile(w http.ResponseWriter, r *http.Request) {
	profile, _ := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
	fmt.Fprintln(w, profile.DisplayName)
}
```

<details>
<summary>Browser service and custom handlers</summary>

<a name="api-browser-service-newbrowserauthentication"></a>

### NewBrowserAuthentication

The same browser service backs protected requests and explicit refresh.

```go
policy := authgorm.BrowserPolicy{AccessTTL: accessTTL, SessionTTL: 24 * time.Hour, IdleTTL: idle}
browser := authgorm.NewBrowserAuthentication(open, authgorm.DefaultBrowserAccounts(db), signer, policy)
```

<a name="api-browser-account-authenticate"></a><a name="api-browser-account-publicprofile"></a>

### Authenticate · PublicProfile

In a custom handler, read the public profile from the verified result. If authentication issues replacement tokens, write them to the response. [Cookie operations](authweb/cookies.go)

```go
verified, err := browser.Authenticate(ctx, issued.AccessToken, issued.RefreshToken, session.Client{})
if err != nil {
	return err
}
fmt.Println("Signed in with provider:", verified.PublicProfile().Username)
// Signed in with provider: alice
```

</details>

## Account recovery

<a name="api-request-reset-newgrants"></a><a name="api-request-reset-requestpasswordreset"></a>

### NewGrants · RequestPasswordReset

Supply your mailer when constructing the grant service. The example checks delivery errors privately. Use `authweb.RequestPasswordReset` for the public HTTP response. [Recovery program](examples/password-recovery/main.go)

```go
grants := authgorm.NewGrants(open, authgorm.DefaultGrantAccounts, passwords, mail, authgorm.GrantOptions{})
request, err := grants.RequestPasswordReset(ctx, account.Email, auth.GrantClient{})
if err != nil {
	return err
}
if request.DeliveryError != nil {
	return request.DeliveryError
}
```

<a name="api-reset-resetpassword"></a>

### ResetPassword

Redeem the token delivered to the recipient. Resetting the password also revokes the account's sessions.

```go
const password = "replacement example password"
if err := grants.ResetPassword(ctx, mail.token.Encode(), password); err != nil {
	return err
}
```

<a name="api-verify-email-requestemailverification"></a><a name="api-verify-email-verifyemail"></a>

### RequestEmailVerification · VerifyEmail

Issue a link for the committed account ID. The recipient returns the token from that email to verify the address. [Verification program](examples/email-verification/main.go)

```go
request, err := grants.RequestEmailVerification(ctx, id, auth.GrantClient{})
if err != nil {
	return err
}
if request.DeliveryError != nil {
	return request.DeliveryError
}
// Alice opens the link sent to her current address.
if err := grants.VerifyEmail(ctx, mail.token.Encode()); err != nil {
	return err
}
```

## Provider accounts

<a name="api-oauth-newoauth"></a>

### NewOAuth

Bind the App ID and registered callback URL once. With signup closed, users can still sign in through an identity they have linked. [Provider sign-in program](examples/provider-sign-in/main.go)

```go
flows, err := authgorm.NewOAuth(open, authgorm.DefaultOAuthAccounts, authgorm.OAuthOptions{
	AppID: "example", AllowSignup: false,
	CallbackURI: func(name string) string { return "https://app.example.test/auth/" + name + "/callback" },
})
if err != nil {
	return err
}
```

<a name="api-begin-link-begin"></a>

### Begin

Pass the current session's verified principal to link a provider. Leave `Link` unset for ordinary sign-in. Redirect to `start.AuthorizationURL` and keep `start.BrowserBinding` in an HttpOnly cookie for the callback.

```go
start, err := flows.Begin(ctx, provider, authgorm.OAuthStartInput{Link: &owner})
if err != nil {
	return err
}
```

<a name="api-provider-browser-completebrowser"></a>

### CompleteBrowser

Use the same signer and access lifetime as password login. Signing runs before commit. On failure, begin a fresh flow. The optional last argument can load a [Project profile](#authenticatebrowser) inside the transaction.

```go
result, issued, err := flows.CompleteBrowser(ctx, provider, callback, signer, accessTTL, nil)
if err != nil {
	return err
}
```

Write `issued` with `cookies.Write(w, issued)` only for sign-in. When `result.Linked` is true, keep the current cookies. [Run the standalone example](docs/standalone.md#run-provider-sign-in)

<details>
<summary>Handle the redirect and callback</summary>

<a name="api-write-binding-writeoauthbinding"></a>

### WriteOAuthBinding

Before redirecting to the provider, save the private binding for this tab.

```go
cookies.WriteOAuthBinding(outbound, start.State, start.BrowserBinding, start.ExpiresAt)
```

<a name="api-take-binding-takeoauthbinding"></a>

### TakeOAuthBinding

On the GET callback, read and expire that binding. Pass it to the service for verification. [Cross-site form callbacks](authweb/oauth_form_post.go)

```go
query := callback.URL.Query()
binding, err := cookies.TakeOAuthBinding(response, callback, query.Get("state"))
if err != nil {
	return authgorm.OAuthCompleteInput{}, err
}
return authgorm.OAuthCompleteInput{State: query.Get("state"), Code: query.Get("code"), BrowserBinding: binding}, nil
```

</details>

<a name="api-complete-link-complete"></a>

### Complete

Use `Complete` for a link-only callback or when your App owns credential issuance after commit. For linking, verify the original session again before completing the request. [Callback example](examples/provider-sign-in/provider.go)

```go
callback.Principal, err = current()
if err != nil {
	return err
}
linked, err := flows.Complete(ctx, provider, callback)
if err != nil {
	return err
}
fmt.Printf("Linked identity: %s/%s\n", linked.Identity.Provider, linked.Identity.ProviderSubject)
// Linked identity: offline/alice-subject
```

<details>
<summary>List or disconnect linked identities</summary>

<a name="api-connections-identities"></a>

### Identities

List the provider connections for the signed-in account.

```go
identities, err := flows.Identities(ctx, verified.Principal)
if err != nil {
	return err
}
for _, identity := range identities {
	fmt.Println("Connected provider:", identity.Provider)
}
// Connected provider: offline
```

<a name="api-unlink-unlink"></a>

### Unlink

Pass the selected provider and subject. The service preserves the user's last available sign-in method.

```go
if err := flows.Unlink(ctx, verified.Principal, result.Identity.Provider, result.Identity.ProviderSubject); err != nil {
	return err
}
fmt.Println("Provider disconnected")
// Provider disconnected
```

</details>

## Session storage

<a name="api-create-session-gormsession-new"></a><a name="api-create-session-create"></a>

### gormsession.New · Create

If your application already verified an account, open a session for it directly. The example uses account 42. [Session program](examples/browser-session/main.go)

```go
sessions := gormsession.New(open, 30*time.Minute)
client := gormsession.Client{UserAgent: "Example browser"}
row, refresh, err := sessions.Create(ctx, 42, 24*time.Hour, client)
if err != nil {
	return err
}
```

<a name="api-signer-newaccesstokens"></a>

### NewAccessTokens

The example generates a disposable signing key. Load your persistent key at startup when sessions must survive restarts.

```go
var key [32]byte
if _, err := rand.Read(key[:]); err != nil {
	return err
}
signer, err := session.NewAccessTokens(key[:])
if err != nil {
	return err
}
```

<a name="api-access-sign"></a><a name="api-access-store-authenticate"></a>

### Sign · Store.Authenticate

Sign an access credential for the session and check it against the stored record. At this level the application checks account eligibility.

```go
access, err := signer.Sign(session.Access{
	AccountID: row.UserID, SessionID: row.ID, ExpiresAt: time.Now().Add(15 * time.Minute),
})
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

<a name="api-rotate-rotate"></a><a name="api-rotate-revoke"></a>

### Rotate · Revoke

Rotate the refresh credential, then revoke this session by its account and session IDs.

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

## Built-in OAuth clients

Choose GitHub, Google, Microsoft, Apple, GitLab.com, Discord, LinkedIn, or Facebook. Pass its client to `Begin`. The example prints each authorization host using disposable credentials. [Provider configuration program](examples/provider-clients/main.go) · [Enable a provider in a generated App](docs/generated-projects.md#enable-an-oauth-provider)

<details>
<summary>Provider configuration examples</summary>

<a name="api-github-newgithub"></a>

### NewGitHub

```go
github := oauth.NewGitHub(oauth.GitHubConfig{
	ClientConfig: oauth.ClientConfig{ClientID: "example-github-id"},
	ClientSecret: "example-github-secret",
})
```

<a name="api-google-newgoogle"></a>

### NewGoogle

```go
google := oauth.NewGoogle(oauth.GoogleConfig{
	ClientConfig: oauth.ClientConfig{ClientID: "example-google-id"},
	ClientSecret: "example-google-secret",
})
```

<a name="api-microsoft-newmicrosoft"></a>

### NewMicrosoft

```go
microsoft := oauth.NewMicrosoft(oauth.MicrosoftConfig{
	ClientConfig: oauth.ClientConfig{ClientID: "example-microsoft-id"},
	ClientSecret: "example-microsoft-secret", Tenant: "common",
})
```

<a name="api-apple-newapple"></a>

### NewApple

Load the P-256 key for your Apple service. Apple's default callback uses a form POST. [Form POST continuation](authweb/oauth_form_post.go)

```go
apple := oauth.NewApple(oauth.AppleConfig{
	ClientConfig: oauth.ClientConfig{ClientID: "example-apple-service"},
	TeamID:       "example-team", KeyID: "example-key", PrivateKey: key,
})
```

<a name="api-gitlab-newgitlab"></a>

### NewGitLab

Register an application on GitLab.com with the `openid`, `profile`, and `email` scopes. GitLab may omit a private email address. [GitLab identity claims](https://docs.gitlab.com/integration/openid_connect_provider/)

```go
gitlab := oauth.NewGitLab(oauth.ProfileConfig{
	ClientConfig: oauth.ClientConfig{ClientID: "example-gitlab-id"},
	ClientSecret: "example-gitlab-secret",
})
```

<a name="api-discord-newdiscord"></a>

### NewDiscord

Register the callback URL in your Discord application. The client requests `identify` and `email` and uses the Discord user ID for linking. [Discord OAuth2](https://docs.discord.com/developers/topics/oauth2)

```go
discord := oauth.NewDiscord(oauth.ProfileConfig{
	ClientConfig: oauth.ClientConfig{ClientID: "example-discord-id"},
	ClientSecret: "example-discord-secret",
})
```

<a name="api-linkedin-newlinkedin"></a>

### NewLinkedIn

Enable **Sign In with LinkedIn using OpenID Connect** for the application. LinkedIn may omit the member's email. [LinkedIn app setup](https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/sign-in-with-linkedin-v2)

```go
linkedin := oauth.NewLinkedIn(oauth.ProfileConfig{
	ClientConfig: oauth.ClientConfig{ClientID: "example-linkedin-id"},
	ClientSecret: "example-linkedin-secret",
})
```

<a name="api-facebook-newfacebook"></a>

### NewFacebook

Register your web callback with the Meta app. Facebook Login uses Graph API v27.0 and app-scoped user IDs. An email returned by Facebook remains unverified. [Meta web login setup](https://developers.facebook.com/docs/facebook-login/guides/advanced/manual-flow/)

```go
facebook := oauth.NewFacebook(oauth.FacebookConfig{
	ClientConfig: oauth.ClientConfig{ClientID: "example-facebook-id"},
	ClientSecret: "example-facebook-secret",
})
```

</details>

## OpenID Connect

<a name="api-slack-oidc-newoidc"></a>

### NewOIDC

Configure a trusted issuer once at startup. For Slack, register your HTTPS callback and enable the `openid`, `profile`, and `email` scopes. The example supplies an offline HTTP client. Omit `HTTPClient` for a hosted issuer. [Runnable Slack example](examples/slack-oidc/main.go) · [Slack app setup](https://docs.slack.dev/authentication/sign-in-with-slack/)

```go
provider, err := oauth.NewOIDC(ctx, oauth.OIDCConfig{
	Name: "slack", Issuer: "https://slack.com",
	ClientID: "example-slack-id", ClientSecret: "example-slack-secret",
	HTTPClient: httpClient,
})
if err != nil {
	return err
}
```

Pass the client to the same sign-in and linking routes as the built-in providers. Auth checks the signed ID token and nonce, then reads the profile from its claims. The callback uses single-use browser state and PKCE. [Start and complete a sign-in](#provider-accounts)

Give each issuer a unique lowercase route name such as `staff` or `slack`. Auth scopes the stored subject to the issuer, so two issuers can both return account `42`. Keep the name and issuer stable across upgrades. When replacing a custom adapter that saved raw subjects, have users link the new provider from an authenticated session before retiring the old one.

## Development

```sh
make check-modules test test-integration vet
make generate check-generated
```
