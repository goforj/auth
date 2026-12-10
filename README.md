<!-- Generated from docs/README.md.tmpl and the programs in examples/. -->
<p align="center">
  <img src="docs/assets/logo.png" width="260" alt="GoForj auth">
</p>
<p align="center">Password and provider sign-in for Go, with your own user model.</p>
<p align="center">
  <a href="go.mod"><img src="docs/assets/badges/go.svg" alt="Minimum Go version"></a>
  <a href="LICENSE"><img src="docs/assets/badges/license.svg" alt="MIT license"></a>
</p>

<!-- goforj:navigation:start -->
<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#customization">Your user model</a> ·
  <a href="#runnable-examples">Examples</a> ·
  <a href="docs/generated-projects.md">Generated Projects</a>
</p>
<!-- goforj:navigation:end -->

Auth verifies credentials and manages revocable browser sessions in SQLite, MySQL, or PostgreSQL through GORM. Your application owns its migrations, signup rules, and authorization checks.

## Quick start

Run a password login against a temporary SQLite database. You need Git access to this private repository, Go 1.25+, and a C compiler.

```sh
git clone https://github.com/goforj/auth.git
cd auth
go run ./examples/browser-authentication
```

```text
GET /me 401
POST /login 200
GET /me 200
Profile: Alice
POST /logout 204
GET /me 401
```

The final request reuses Alice's original cookies after logout.

<a name="api-protected-protect"></a>
<a name="api-protected-profilefromcontext"></a>

### Protect · ProfileFromContext

The middleware checks the session and loads the public profile before the handler runs. Here `browser` uses the application's database and signing key, and `directClient` reads the peer address. [Complete HTTP example](examples/browser-authentication/main.go)

```go
protect := authweb.Protect(cookies, browser.Authenticate, directClient)
me := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	profile, _ := authweb.ProfileFromContext[authgorm.BrowserProfile](r.Context())
	fmt.Fprintln(w, profile.DisplayName)
})
mux.Handle("GET /me", protect(me))
```

## Install in your app

With `github.com/goforj/auth` in `GOPRIVATE`, install the module from your app directory.

```sh
go get github.com/goforj/auth
```

Apply the account and session migrations before serving requests. Use a persistent signing key shared by the replicas. [SQLite schema](examples/internal/demo/accounts.sql) · [Token signing](examples/internal/demo/tokens.go) · [Existing browser sessions](authgorm/migrations/browser-sessions.md)

<a name="customization"></a>

## Use your own user model

<a name="api-enroll-createlocal"></a>

### CreateLocal

Pass your account insert to `CreateLocal`. Here `proof.createMember` claims an invitation and inserts the member in one transaction. A failed insert leaves the invitation usable. [Invitation example](examples/invited-member/main.go)

```go
id, err := enrollment.CreateLocal(ctx, credentials, proof.createMember)
if err != nil {
	return err
}
```

| Change | Edit |
| --- | --- |
| Add a profile field | Your model and migration. Return the field in your [public profile](authgorm/browser.go). |
| Use an existing account table | Map its columns in your [account bindings](integration/testdata/custommembers/internal/members/accounts.go). |
| Customize a generated App | Set signup and mail delivery in `auth.go`. Replace routes in `auth_routes.go`. [Adoption, upgrades, and local copies](docs/generated-projects.md) |

## Runnable examples

To try the recovery example, run this from the checkout.

```sh
go run ./examples/password-recovery
```

| Name | Workflow |
| --- | --- |
| [browser-authentication](examples/browser-authentication/main.go) | Sign in, read a protected profile, and log out. |
| [invited-member](examples/invited-member/main.go) | Enroll a member in the organization named by an invitation. |
| [password-recovery](examples/password-recovery/main.go) | Reset a password by email and check that the previous session is revoked. |
| [provider-sign-in](examples/provider-sign-in/main.go) | Link an identity, then sign in with it while public signup is closed. |
| [browser-session](examples/browser-session/main.go) | Create, rotate, and revoke a session for an already-authenticated account. |

The offline provider stands in for GitHub, Google, Microsoft, or Apple. [Provider clients](oauth) · [Apple form callback](authweb/oauth_form_post.go)

## API index

| Category | Functions |
| ---: | :--- |
| **Protected routes** | [Protect](#api-protected-protect) · [ProfileFromContext](#api-protected-profilefromcontext) |
| **Account creation** | [CreateLocal](#api-enroll-createlocal) |

## Development

```sh
make test test-integration vet
make generate check-generated
```
