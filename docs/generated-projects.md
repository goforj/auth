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

## First adoption

1. In the Project's existing `.goforj.yml`, set `render.auth_module` to `true`. Keep the existing auth and database component selections. Omitting the setting keeps rendered auth.
2. From the Project root, run `"$renderer_dir/forj" render`. On first adoption it recognizes stock generated auth. Adoption stops if it finds customized or unrecognized auth files. Preserve those files, move your changes into the appropriate bindings, routes, or App provider, then rerun the renderer after reconciling the reported paths.
3. Review the seeded migrations under `migrations/app/default` for the default owner, build with `"$renderer_dir/forj" build`, and apply the new migrations with the owning App's `migrate` command during the rollout window. Keep the previously applied migration files and IDs intact. Apps sharing a database apply the new migrations through a single owner. [Identify the schema owner](../integration/README.md#multi-app-schema-ownership) Pause legacy writers before the browser and recovery migrations as described in their rollout instructions. Previously issued unbound recovery grants become unusable. Keep the existing signing key and cookie configuration to carry valid browser sessions forward. [Recovery grants](../authgorm/migrations/README.md) · [Browser sessions](../authgorm/migrations/browser-sessions.md)

## What to edit

| Change | Project file or setting |
| --- | --- |
| Add an organization or rename the account table | Keep the model and new migration in the Project. Map its fields with transaction-bound account adapters. [Members model](../integration/testdata/custommembers/internal/members/member.go) · [Bindings](../integration/testdata/custommembers/internal/members/accounts.go) |
| Require invitations, disable public signup, or send branded mail | Configure the default App in `app/auth.go` or a named App in `app/<name>/auth.go`. `bindings.AllowSignup = false` closes public signup while preserving operator provisioning. [App provider](../integration/testdata/custommembers/app/auth.go) |
| Replace one route | Edit `app/auth_routes.go` or `app/<name>/auth_routes.go`. Supply the middleware your replacement needs. The renderer preserves this route list. [Route ownership and API metadata](../integration/README.md#app-owned-routes-and-api-metadata) |

Apps that share an auth database designate one schema owner with `auth_schema_owner`. The owner handles migrations, bootstrap, and cleanup. Each App can still choose its own routes and admission policy. Apps sharing browser sessions also need compatible signing keys and cookies. [Shared and independent Apps](../integration/README.md#multi-app-schema-ownership)

## Upgrade the module

Select the desired revision with `go get github.com/goforj/auth@<revision>` in the Project. Review its migration inputs, build, and test the Project. The renderer accepts a newer compatible pin within the private v0.0.x series. Its next render preserves your pin, account model, App providers, route edits, and seeded migration history. [Module-only upgrade check](../integration/module-pin.sh) · [Pin preservation check](../integration/owner-pin.sh)

## Maintain a local copy

For changes to the library's credential or session implementation, copy the selected revision to `third_party/goforj-auth` and record its upstream commit. Keep the module declaration in that copy. Select the copy from the Project's module root.

```sh
go mod edit -replace=github.com/goforj/auth=./third_party/goforj-auth
```

Rerendering preserves the replacement. To return to upstream, run `go mod edit -dropreplace=github.com/goforj/auth` and select the desired revision with `go get`.
