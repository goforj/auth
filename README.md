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

Start with the stock `users` table or use account adapters to sign people in against your existing schema. Your app owns its models, migrations, signup flow, and authorization rules. Password checks, account recovery, and browser sessions can then be upgraded together with `go get`.

Using PostgreSQL through `database/sql`? [Choose a store](docs/adapters.md#choose-a-store) for password login, registration, recovery and optional OAuth. The [session migration](docs/adapters.md#migrate-the-session-table) adds fixed and sliding expiry to the new stores.

## Quick start

<a name="api-web-login-login"></a>

### Login

Pass the GoForj `web.Context` directly to `authweb.Login`. The app's `authenticate` callback checks the password and returns the public username and session tokens. [Complete GoForj web example](examples/goforj-web/main.go)

```go
router.POST("/login", func(c web.Context) error {
	client := auth.GrantClient{UserAgent: c.Header("User-Agent"), IPAddress: c.RealIP()}
	w := c.ResponseWriter()
	return authweb.Login(c, client, authenticate,
		func(tokens authweb.SessionTokens) { cookies.Write(w, tokens) },
		func() { cookies.Clear(w) },
	)
})
```

Try an incorrect password, then sign in as Alice. This example uses a temporary SQLite database and requires Go 1.26+, a C compiler, and Git access to this repository.

```sh
git clone https://github.com/goforj/auth.git
cd auth
go -C examples/goforj-web run .
```

```text
Incorrect password: 401
Signed in: 200 alice
```

For a standard-library server, the [net/http example](examples/browser-authentication/main.go) also shows a protected profile route, cookie refresh, and logout.

<a name="customization"></a>
<a name="use-your-own-user-model"></a>

## Customize your accounts and flows

| What you want | Where to change it |
| --- | --- |
| Add an organization or a profile field | Add it to your model and migration. The members app returns `organization_id` from its own profile route. [Member model](integration/testdata/custommembers/internal/members/member.go) · [Profile route](integration/testdata/custommembers/internal/members/controller.go) |
| Use an existing account table | Supply account adapters for password login, recovery, and OAuth as needed. The members example maps `handle` to username and `address` to email. [Members adapters](integration/testdata/custommembers/internal/members/accounts.go) · [Adapter contract tests](authgorm/accounttest/README.md) |
| Replace a generated route | Register your handler and middleware in `app/auth_routes.go`. [App-owned routes](integration/README.md#app-owned-routes-and-api-metadata) |
| Send branded recovery emails | Implement `GrantDelivery` to send reset and verification links through your mailer. [Delivery interface](grants.go) · [Custom delivery](integration/testdata/custommembers/app/auth.go) |
| Issue a session after your own sign-in flow | Pass the verified account ID to the session store. [Runnable session example](examples/browser-session/main.go) |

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

In a generated App, select the adapters in `app/auth.go`. This App closes public signup and uses its own recovery mailer. Existing members can still sign in and reset their passwords. [Complete App wiring](integration/testdata/custommembers/app/auth.go)

```go
bindings := members.BindAccounts(connections.Default)
bindings.AllowSignup = false
return auth.NewServiceWithBindings(bindings, dependencies, brandedDelivery{}), nil
```

The adapters use `int64` account IDs. Your Project owns its migrations, including the session and recovery tables required by the GORM services. Rerendering preserves your account model, App wiring, and applied migrations. [Upgrade the module or maintain a local copy](docs/generated-projects.md#upgrade-the-module)

## Install in your app

With `github.com/goforj/auth` in `GOPRIVATE`, install the module from your app directory.

```sh
go get github.com/goforj/auth
```

Apply your migrations before serving requests. The GORM services support SQLite, MySQL, and PostgreSQL. Use a persistent signing key shared by the replicas. [SQLite schema](examples/internal/demo/accounts.sql) · [Token signing](examples/internal/demo/tokens.go) · [Existing browser sessions](authgorm/migrations/browser-sessions.md)

## Runnable examples

Use the [quick start](#quick-start) command with any example directory in place of `goforj-web`. Each program uses SQLite and runs offline once Go has downloaded the dependencies.

- Sign in with [GoForj Web](examples/goforj-web/main.go) or [net/http](examples/browser-authentication/main.go), then try the [browser session lifecycle](examples/browser-session/main.go).
- [Invite a member](examples/invited-member/main.go), [verify an email](examples/email-verification/main.go), or [reset a password](examples/password-recovery/main.go).
- [Configure provider clients](examples/provider-clients/main.go), [verify a Slack ID token](examples/slack-oidc/main.go), or [link a sign-in provider](examples/provider-sign-in/main.go).

## API index

| Category | Functions |
| ---: | :--- |
| **GoForj web** | [Login](#api-web-login-login) |
| **Enrollment** | [NewEnrollment](#api-enroll-newenrollment) · [CreateLocal](#api-enroll-createlocal) |
| **Password login** | [NewLocalAuthentication](#api-login-newlocalauthentication) · [Authenticate](#api-login-authenticate) |
| **net/http routes** | [Protect](#api-http-routes-protect) · [LoginHandler](#api-http-routes-loginhandler) · [RefreshHandler](#api-http-routes-refreshhandler) · [LogoutHandler](#api-http-routes-logouthandler) |
| **Protected requests** | [ProfileFromContext](#api-protected-profilefromcontext) · [NewBrowserAuthentication](#api-browser-service-newbrowserauthentication) · [Authenticate](#api-browser-account-authenticate) · [PublicProfile](#api-browser-account-publicprofile) |
| **Recovery** | [NewGrants](#api-request-reset-newgrants) · [RequestPasswordReset](#api-request-reset-requestpasswordreset) · [ResetPassword](#api-reset-resetpassword) |
| **Email verification** | [RequestEmailVerification](#api-verify-email-requestemailverification) · [VerifyEmail](#api-verify-email-verifyemail) |
| **Provider accounts** | [NewOAuth](#api-oauth-newoauth) · [Begin](#api-begin-link-begin) · [Complete](#api-complete-link-complete) · [Identities](#api-connections-identities) · [Unlink](#api-unlink-unlink) |
| **Access credentials** | [NewAccessTokens](#api-signer-newaccesstokens) · [Sign](#api-access-sign) · [Store.Authenticate](#api-access-store-authenticate) |
| **Session storage** | [gormsession.New](#api-create-session-gormsession-new) · [Create](#api-create-session-create) · [Rotate](#api-rotate-rotate) · [Revoke](#api-rotate-revoke) |
| **Built-in OAuth clients** | [NewGitHub](#api-github-newgithub) · [NewGoogle](#api-google-newgoogle) · [NewMicrosoft](#api-microsoft-newmicrosoft) · [NewApple](#api-apple-newapple) · [NewGitLab](#api-gitlab-newgitlab) · [NewDiscord](#api-discord-newdiscord) · [NewLinkedIn](#api-linkedin-newlinkedin) · [NewFacebook](#api-facebook-newfacebook) |
| **OpenID Connect** | [NewOIDC](#api-slack-oidc-newoidc) |

## Password login

<a name="api-login-newlocalauthentication"></a><a name="api-login-authenticate"></a>

### NewLocalAuthentication · Authenticate

With the stock account binding, users can sign in by email or username. A successful call returns the account ID and the committed session's refresh credential.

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

## Browser requests

<a name="api-http-routes-protect"></a><a name="api-http-routes-loginhandler"></a><a name="api-http-routes-refreshhandler"></a><a name="api-http-routes-logouthandler"></a>

### Protect · LoginHandler · RefreshHandler · LogoutHandler

Mount the four routes on a standard `http.ServeMux`. Your `authenticate` callback chooses the public login response. `directClient` reads the request's peer address. [Runnable example](examples/browser-authentication/main.go)

```go
protect := authweb.Protect(cookies, browser.Authenticate, directClient)
mux.Handle("POST /login", authweb.LoginHandler(cookies, authenticate, directClient))
mux.Handle("GET /me", protect(http.HandlerFunc(showProfile)))
mux.Handle("POST /refresh", authweb.RefreshHandler(cookies, browser.Refresh, directClient))
mux.Handle("POST /logout", protect(authweb.LogoutHandler(cookies, sessions.Revoke)))
```

<a name="api-protected-profilefromcontext"></a>

### ProfileFromContext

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

<a name="api-complete-link-complete"></a>

### Complete

Read the provider's state and code and the browser's binding cookie into `callback`. For linking, verify the session again before completing the request. [Callback example](examples/provider-sign-in/provider.go)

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
make test test-integration vet
make generate check-generated
```
