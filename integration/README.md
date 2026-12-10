# Browser upgrade test

One Chromium browser signs in on a generated SQLite App and keeps its cookies while the binary changes. Two upgraded processes then share the database and signing key. The test checks access-only authentication, simultaneous refresh requests with one winner, rejection of the superseded cookie, and immediate revocation on the other process.

Run the script with a GoForj checkout at commit `12e884e2ea57a634cde7a32a8f9fe8e4cacf9508`. It builds both binaries under `/tmp`, applies the private patch to a disposable copy of the framework templates, and runs the generated SQLite auth tests. Wire must be on the executable search path. Node.js must be able to resolve Playwright. Install its Chromium browser or set `CHROMIUM_PATH` to an existing Chrome or Chromium executable.

```sh
./integration/upgrade.sh /path/to/goforj
```

The private renderer keeps legacy auth when `render.auth_module` is absent. Set it to `true` in `.goforj.yml` to adopt the module. First adoption checks existing auth files against known templates. Projects with customized or unknown-baseline auth must reconcile those files explicitly. Once adopted, the renderer preserves Project edits.

With private repository read access, run `AUTH_VERIFY_MODULE_PINS=1 ./integration/upgrade.sh /path/to/goforj` to also build the same generated sources against two remote module pins. The test creates a stock account with each binary and checks that the newer module restores username and email trimming. It checks every Go source file before and after both builds. [Module pin test](module-pin.sh)

Protected-request recovery extends the server session and writes only the access cookie. Explicit refresh rotates the secret and updates the browser refresh cookie's expiry. This lets the browser receive a delayed recovery response after explicit refresh and keep its new refresh cookie. Each instance retains a bounded, two-second proof of its own last rotation for in-flight protected requests. A request arriving at another instance with a previous refresh cookie must retry with the current browser credential. All participating instances should use the updated adapter before relying on cross-instance revocation.
