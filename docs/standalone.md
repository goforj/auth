# Run the browser example in your own module

Use Go 1.26 or later for the GoForj web adapter, with CGO enabled and a C compiler for SQLite. Start at the root of an auth checkout. The example uses public imports and has its own SQLite schema.

```sh
auth_src=$PWD
work=$(mktemp -d)
cp -R examples/goforj-web "$work/accounts"
cd "$work/accounts"
export GOWORK=off
go mod edit -module=example.com/accounts -replace="github.com/goforj/auth=$auth_src"
go run -mod=readonly .
```

The local replacement selects the exact checkout you copied the example from. The [consumer test](../integration/consumer.sh) runs these steps and compares the result with the [expected responses](../examples/goforj-web/output.txt). Once the version you want is available, remove the replacement and select that version in place of `v0.0.0` before deploying.

The program creates Alice, starts an HTTPS server on a temporary loopback port, and sends requests through a cookie jar. After logout, the client resends a saved copy of both cookies. A 401 confirms that the server revoked the session. The program then closes the server and database.

## Choose persistence outside the router

The [routes](../examples/goforj-web/main.go) accept an [`auth.BrowserStore`](../browser.go). The [example account setup](../examples/goforj-web/accounts.go) chooses a store and creates Alice. Your App can supply an existing account instead.

| App database | Store for `routes(store, signer)` | Registration callback for the stock schema |
| --- | --- | --- |
| SQLite, MySQL, or PostgreSQL with GORM | `authgorm.New(db)` | `authgorm.CreateAccount` |
| PostgreSQL with `database/sql` | `authsql.Postgres(pool)` | `authsql.CreateAccount` |

When your account table differs, [bind your own queries](adapters.md#use-a-project-account-directory). Use the transaction supplied by the adapter for account and audit writes. The Project owns migrations and driver configuration. Changing stores does not convert existing tables or move data.

## Use the routes in a service

1. Replace [the example setup](../examples/goforj-web/setup.go) with your database pool. Apply the [SQLite tables](../examples/goforj-web/accounts.sql) once through your migration tool for a new SQLite database. For existing schemas, apply the [browser and lifetime migrations](adapters.md#migrate-the-session-table).
2. Load a persistent random key from your secret manager and call `session.NewAccessTokens`. Use the same key on replicas that share sessions. Generating a key at process start makes access tokens fail verification after a restart.
3. Mount [`routes(store, signer)`](../examples/goforj-web/main.go) on your HTTPS server.
4. Keep secure cookies on HTTPS. For a loopback HTTP experiment only, use `authweb.Cookies{AllowHTTP: true}`. If you deploy behind a proxy, configure both the router and the middleware's client resolver to trust only that proxy. Use the same client identity for login and later requests.
5. Apply your App's request origin and CSRF protections before exposing cookie-authenticated routes. The example has no public listener and includes no cross-origin access policy.

## Run provider sign-in

Start in the auth checkout. The [provider example](../examples/provider-sign-in/main.go) includes its own SQLite schema and an offline provider. Run it in a separate module to check that your application needs only public imports.

```sh
auth_src=$PWD
work=$(mktemp -d)
cp -R examples/provider-sign-in "$work/provider"
cd "$work/provider"
export GOWORK=off
go mod init example.com/provider
go mod edit -require=github.com/goforj/auth@v0.0.0 -replace="github.com/goforj/auth=$auth_src"
go mod tidy
go run -mod=readonly .
```

The program links Alice's account, signs her in with the linked provider, lists the connection, then removes it. [Expected output](../examples/provider-sign-in/output.txt)

For a browser App, replace the [offline exchange](../examples/provider-sign-in/provider.go) with your configured provider and two HTTP routes. Save the binding before redirecting. On the callback, read it with the same cookie policy. Pass the binding, state and code to `CompleteBrowser`. If the flow links an identity, supply the original session's verified principal again and leave the browser session cookies alone. Otherwise write the returned pair. Restart at `Begin` after a failed callback.

The provider example uses the existing GORM browser API. To add a provider to the first example, use [the provider store for your browser](adapters.md) and keep its session limits consistent across login methods.
