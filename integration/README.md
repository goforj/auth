# Generated Project verification

## Browser upgrade

One Chromium browser signs in on a generated SQLite App and keeps its cookies while the binary changes. Two upgraded processes then share the database and signing key. The test checks access-only authentication, simultaneous refresh requests with one winner, rejection of the superseded cookie, and immediate revocation on the other process.

Run the script with a GoForj checkout at commit `12e884e2ea57a634cde7a32a8f9fe8e4cacf9508`. It builds both binaries under `/tmp`, applies the private patch to a disposable copy of the framework templates, and runs the generated SQLite auth tests. Wire must be on the executable search path. Node.js must be able to resolve Playwright. Install its Chromium browser or set `CHROMIUM_PATH` to an existing Chrome or Chromium executable.

```sh
./integration/upgrade.sh /path/to/goforj
```

The private renderer keeps legacy auth when `render.auth_module` is absent. Set it to `true` in `.goforj.yml` to adopt the module. First adoption checks existing auth files against known templates. Projects with customized or unknown-baseline auth must reconcile those files explicitly. Once adopted, the renderer preserves Project edits.

With private repository read access, run `AUTH_VERIFY_MODULE_PINS=1 ./integration/upgrade.sh /path/to/goforj` to also build the same generated sources against two remote module pins. The test creates a stock account with each binary and checks that the newer module restores username and email trimming. It checks every Go source file before and after both builds. [Module pin test](module-pin.sh)

The renderer treats its private auth requirement as a minimum within the `v0.0.x` series. A Project can [upgrade the core and GORM drivers together](../docs/generated-projects.md#upgrade-the-module) or keep a local copy. Rerendering retains that choice. The owner-pin test removes all three replacements and verifies that the selected remote versions survive a render and build. [Pin preservation](owner-pin.sh)

After the browser tracking migration, protected requests can extend a browser session past its original cookie expiry. If an extension requires a fresh cookie, one database update selects the request allowed to send it. An immediately preceding credential, bound to the same browser and address, can recover access on any replica for two seconds. That response carries no refresh cookie. Explicit refresh still requires the current credential. Drain legacy writers and in-flight responses when enabling the new behavior. [Migration and rollout](../authgorm/migrations/browser-sessions.md) · [Two-replica starter test](browser-sliding.cjs)

## Protected request cost

Set `AUTH_MEASURE_REQUESTS=200` for the upgrade run to measure the protected profile route. The test alternates between two local App processes using one SQLite database. It counts queries to the account and session tables from GORM logs. It repeats the requests with the session cache's file path below a regular file, forcing cache I/O to fail. [Measurement script](request-cost.py)

One local run at private revision `6e7982a` made 200 warm requests per row. The full browser sends both the access and refresh cookies. An access-only client skips the browser expiry check. Latency includes SQL logging and loopback HTTP while other tests were running on the same machine. These measurements use the default two-hour idle window. An idle window of ten minutes or less writes session activity on each authenticated request. Use the query counts to compare work and rerun latency measurements on the deployment hardware.

| Binary | Session cache | Cookies | Reads per request | Writes per request | Median | 95th percentile |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Original | Memory | Access | 0 | 0 | 0.12 ms | 0.16 ms |
| Original | Memory | Both | 0 | 0 | 0.11 ms | 0.14 ms |
| Original | Unavailable | Access | 3 | 0 | 0.24 ms | 0.34 ms |
| Original | Unavailable | Both | 3 | 0 | 0.21 ms | 0.32 ms |
| Adopted | Memory | Access | 2 | 0 | 0.20 ms | 0.31 ms |
| Adopted | Memory | Both | 3 | 0 | 0.26 ms | 0.38 ms |
| Adopted | Unavailable | Access | 2 | 0 | 0.21 ms | 0.30 ms |
| Adopted | Unavailable | Both | 3 | 0 | 0.27 ms | 0.41 ms |

## Multi-App schema ownership

With module-based auth enabled, `auth_schema_owner` names the App responsible for one physical auth schema. The setting controls migration seeding, automatic bootstrap, and cleanup registration. Omitted values select `app`, preserving the default App's existing `migrations/app/default` stream. An independent App selects itself. The named owner must enable auth and a database, and its own ownership setting must resolve to itself.

Set these ownership fields within the Project's existing `.goforj.yml`, retaining its component selections:

```yaml
render:
  auth_module: true
  auth_schema_owner: app
apps:
  dashboard:
    auth_schema_owner: app
  staff:
    auth_schema_owner: staff
```

Here `app` and `dashboard` share the `app` migration stream. The independent `staff` schema receives the same stable original IDs and the module's forward migrations under `migrations/staff/default`. Existing migration files remain Project-owned across renders. Changing ownership after applying migrations requires an explicit plan for the existing streams and databases.

Each App owns its `auth.go` provider under `app` or `app/<name>`. Its `bindings.AllowSignup` value controls public admission independently of schema ownership. Setting it to `false` closes public registration while retaining trusted operator provisioning. Enable the scheduler component in an owner that should run automatic cleanup.

Select each App's database through its existing environment overrides, such as `STAFF_DB_SQLITE_DATABASE`. Choose signing keys, cookie scope, and cache prefixes deliberately. Apps sharing browser login need compatible keys, cookies, and session storage. An isolated App uses separate storage and its own signing key and cache prefix. Each App's `oauth` component controls its own provider and route policy. The schema owner cleans OAuth state when any consumer of that schema enables OAuth.

Run the generated entry-point check against the private framework checkout. Wire must be on `PATH`, and Go needs read access to the pinned private auth module:

```sh
./integration/multi-app.sh /path/to/goforj-auth-integration
```

The check first builds and uses a single-App Project, then adds named Apps and builds four binaries. The existing App provider and Project user source must remain unchanged. It verifies shared and independent databases, one cleanup registration per owner, automatic bootstrap ownership, independent signup policy, dashboard-only OAuth routes, and a non-auth App. It also checks a shared browser cookie across App processes, rejection by the isolated App, fresh migrations, forward migration of pending legacy grants, preserved sessions, and repeated migration execution. App route edits and seeded migration bytes must survive rerender.

The typed forward migration seeds snapshot the module's SQL inputs. Regenerate them after changing those inputs, then verify a second pass:

```sh
./integration/generate-grant-migration.py /path/to/goforj-auth-integration
./integration/generate-grant-migration.py /path/to/goforj-auth-integration --check
```

## App-owned routes and API metadata

Module-based Apps own their endpoint list in `app/auth_routes.go` or `app/<name>/auth_routes.go`. Replace one handler in `AuthRoutes.Routes` and retain the middleware required by that endpoint. The static route list gives normal `forj build` the selected handler's request and response schemas. Cookie security follows the middleware actually mounted on the route. A replacement handler does not inherit the standard refresh-cookie requirement merely because its path is `/auth/refresh`.

The first render makes a targeted migration from a known generated controller mount to the App-owned route provider, preserving surrounding App route code. Later renders preserve that composition and the owned handler list. Customized controllers remain available through their existing routes for explicit reconciliation. Direct callers of `Controller.Routes()` retain its runtime local and OAuth selection.

The multi-App check uses normal builds and compares every registered auth method and path from `route:list` with each App's OpenAPI document. It also verifies a custom profile response behind explicit auth middleware and a replacement refresh handler with its own public policy. API artifacts remain at `build/openapi.json` for the default App and `build/<name>/openapi.json` for a named App.


## Generated database and starter checks

The database matrix builds the stock App twice per engine, with local auth alone and with OAuth. It runs the generated auth suite, creates and resets an operator account through the binary, completes a verification-required registration over HTTP, and scrapes the login counter. The suites use a temporary SQLite file or disposable MySQL and PostgreSQL containers. The Apple callback check uses a local HTTPS provider fixture and Chromium. [Database matrix](generated-sql.sh) · [Operator and HTTP workflow](operator-workflow.py) · [Cross-site callback](oauth-form-post.cjs)

The starter Project enables the full component set on the default Vue App, shares that database with a React App, and gives the server-rendered App its own database. The check builds all three frontends and binaries and signs in through each visible form. [Starter Project](starter-project.py) · [Browser sign-in](starter-login.cjs)


## Request inspection

The adopted server excludes routes with an `auth` path segment from request and response capture, trace replay, and raw URL logging. It uses the matched route pattern to make that decision. Aggregate HTTP and auth metrics continue to work. A Project with its own HTTP server, inspector, or auth namespace must provide the same exclusion there. Never record browser cookies, callback form fields, recovery links, or continuation HTML in a replay store.
