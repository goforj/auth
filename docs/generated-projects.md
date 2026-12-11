# Adopt auth in a generated GoForj Project

Module-based auth is available in the private renderer. Standalone Go applications can import the module directly. [Standalone quick start](../README.md#quick-start)

## Build the private renderer

From the auth checkout, use Go 1.27 or later to build the same patched CLI used by the upgrade suite. These commands put the binary in a temporary directory. Keep this shell open for the adoption steps below. [Browser upgrade workflow](../integration/upgrade.sh)

```sh
auth_src=$PWD
renderer_dir=$(mktemp -d)
git -C "$renderer_dir" init -q
git -C "$renderer_dir" fetch -q --depth=1 https://github.com/goforj/goforj.git 12e884e2ea57a634cde7a32a8f9fe8e4cacf9508
git -C "$renderer_dir" checkout -q --detach FETCH_HEAD
git -C "$renderer_dir" apply --unidiff-zero "$auth_src/integration/session-integration.patch"
(cd "$renderer_dir" && go build -o "$renderer_dir/forj" ./cmd/forj)
```

## Try package publishing

The private CLI can copy a dependency's starter files into a Project. From a Project that selects a version of `github.com/goforj/auth` with the `models` group, preview its source, then create the files.

```sh
"$renderer_dir/forj" package:publish github.com/goforj/auth --group models --diff
"$renderer_dir/forj" package:publish github.com/goforj/auth --group models --apply
```

The group publishes `User` and its repository together in `internal/users/user.go`, following the `forj make:model` layout. Identical files are skipped. If a destination contains different source, the preview shows the difference and apply stops before installing the group. The Project owns the file after publication. A fresh auth render seeds it once and adds the App bindings. Later renders preserve edits, renames, and deletions.

To offer a group from another Go module, put its starter files under `goforj/publish/<group>/`. The paths below that directory are their destinations. For example, `goforj/publish/receipts/internal/billing/receipt.go` publishes to `internal/billing/receipt.go`. Files are copied verbatim. Use ordinary files and directories and keep dotfiles and Go module or workspace manifests out of the group.

To try both the auth group and an independent module in disposable Projects, run this from the private auth checkout after building the renderer.

```sh
python3 integration/package-publish.py --forj "$renderer_dir/forj"
```

## First adoption

1. Set `render.auth_module` to `true` in the Project's existing `.goforj.yml`. Keep its auth and database components.
2. Run `"$renderer_dir/forj" render` from the Project root. If the renderer reports customized auth files, preserve your edits, reconcile the listed paths, and rerun it.
3. Review the new migrations and run `"$renderer_dir/forj" build`. The default owner's migration directory is `migrations/app/default`. Preserve the IDs and contents of applied migrations.
4. Pause legacy writers and run the owning App's `migrate` command during rollout. Apps sharing one database use one migration owner. [Choose the schema owner](../integration/README.md#multi-app-schema-ownership)

Keep the existing signing key and cookie configuration to preserve browser sessions. Users with pending unbound recovery links will need new links. [Recovery rollout](../authgorm/migrations/README.md) · [Browser rollout](../authgorm/migrations/browser-sessions.md)

## What to edit

| Change | Project file or setting |
| --- | --- |
| Add an organization or rename the account table | Keep the model and new migration in the Project. Map its fields with transaction-bound account adapters. [Members model](../integration/testdata/custommembers/internal/members/member.go) · [Bindings](../integration/testdata/custommembers/internal/members/accounts.go) |
| Require invitations, disable public signup, or send branded mail | Configure the default App in `app/auth.go` or a named App in `app/<name>/auth.go`. `bindings.AllowSignup = false` closes public signup while preserving operator provisioning. [App provider](../integration/testdata/custommembers/app/auth.go) |
| Replace one route | Edit `app/auth_routes.go` or `app/<name>/auth_routes.go`. Supply the middleware your replacement needs. The renderer preserves this route list. [Route ownership and API metadata](../integration/README.md#app-owned-routes-and-api-metadata) |

Apps that share an auth database designate one schema owner with `auth_schema_owner`. The owner handles migrations, bootstrap, and cleanup. Each App can still choose its own routes and admission policy. Apps sharing browser sessions also need compatible signing keys and cookies. [Shared and independent Apps](../integration/README.md#multi-app-schema-ownership)

## Enable an OAuth provider

With the OAuth component enabled, the private renderer registers GitHub, Google, Microsoft, Apple, GitLab.com, Discord, LinkedIn, and Facebook. Configure the providers your App offers. For Discord, set `AUTH_OAUTH_DISCORD_CLIENT_ID` and `AUTH_OAUTH_DISCORD_CLIENT_SECRET` and register the callback `<APP_URL>/api/v1/auth/oauth/discord/callback` in the Discord developer portal. Direct the sign-in button to `/api/v1/auth/oauth/discord/start`.

The generated `internal/auth/README.md` lists each provider's environment variables. Existing generated Apps can rerender with the updated private CLI to pick up the new registry. [Standalone provider clients](../README.md#built-in-oauth-clients)

### Add an OpenID Connect issuer

Construct an OIDC client in the App-owned `NewAuthService` factory in `app/auth.go` or `app/<name>/auth.go`. Change its return type to `(*auth.Service, error)` and return `auth.NewServiceWithBindings(bindings, dependencies, delivery), nil` at the end. Add imports for `context`, `time`, `github.com/goforj/auth/oauth`, and `github.com/goforj/env/v2`.

Before the factory returns, register the client when this App enables OAuth and you explicitly enable the issuer:

```go
if dependencies.Providers.Policy.Enabled && env.GetBool("AUTH_OAUTH_CORPORATE_ENABLED", "false") {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := oauth.NewOIDC(ctx, oauth.OIDCConfig{
		Name:         "corporate",
		Issuer:       env.Get("AUTH_OAUTH_CORPORATE_ISSUER", ""),
		ClientID:     env.Get("AUTH_OAUTH_CORPORATE_CLIENT_ID", ""),
		ClientSecret: env.Get("AUTH_OAUTH_CORPORATE_CLIENT_SECRET", ""),
	})
	if err != nil {
		return nil, err
	}
	if err := dependencies.Providers.Register(auth.NewOAuthProvider(client)); err != nil {
		return nil, err
	}
}
```

Set those variables only in the App that offers this issuer. Use the exact trusted HTTPS tenant or realm issuer URL supplied by Okta, Auth0, Keycloak, or your identity service, including its path.

Discovery runs once during App construction when the opt-in is enabled. A discovery failure stops startup. Apps without the opt-in perform no discovery. Profile fields come from signed ID-token claims and are optional.

Register providers before serving requests. `Register` rejects duplicate names and preserves the stock providers and App policy.

Register `<APP_URL>/api/v1/auth/oauth/corporate/callback` with the issuer, and direct the sign-in button to `/api/v1/auth/oauth/corporate/start`. Run `"$renderer_dir/forj" build` to regenerate wiring and compile the updated factory. The generated adapter carries the OIDC issuer and client binding through the browser flow, so changing the issuer invalidates pending callbacks before exchanging their codes.

## Upgrade the module

Select the desired revision with `go get github.com/goforj/auth@<revision>` in the Project. Review its migration inputs, build, and test the Project. The renderer accepts a newer compatible pin within the private v0.0.x series. Its next render preserves your pin, account model, App providers, route edits, and seeded migration history. [Module-only upgrade check](../integration/module-pin.sh) · [Pin preservation check](../integration/owner-pin.sh)

## Maintain a local copy

For changes to the library's credential or session implementation, copy the selected revision to `third_party/goforj-auth` and record its upstream commit. Keep the module declaration in that copy. Select the copy from the Project's module root.

```sh
go mod edit -replace=github.com/goforj/auth=./third_party/goforj-auth
```

Rerendering preserves the replacement. To return to upstream, run `go mod edit -dropreplace=github.com/goforj/auth` and select the desired revision with `go get`.
