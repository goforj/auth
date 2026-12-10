# Browser upgrade test

One Chromium browser signs in on a generated SQLite App and keeps its cookies while the binary changes. Two upgraded processes then share the database and signing key. The test checks access-only authentication, simultaneous refresh requests with one winner, rejection of the superseded cookie, and immediate revocation on the other process.

Run the script with a GoForj checkout at commit `12e884e2ea57a634cde7a32a8f9fe8e4cacf9508`. It builds both binaries under `/tmp`, applies the private patch to a disposable copy of the framework templates, and runs the generated SQLite auth tests. Wire must be on the executable search path. Node.js must be able to resolve Playwright. Install its Chromium browser or set `CHROMIUM_PATH` to an existing Chrome or Chromium executable.

```sh
./integration/upgrade.sh /path/to/goforj
```

The private renderer keeps legacy auth when `render.auth_module` is absent. Set it to `true` in `.goforj.yml` to adopt the module. First adoption checks existing auth files against known templates. Projects with customized or unknown-baseline auth must reconcile those files explicitly. Once adopted, the renderer preserves Project edits.

With private repository read access, run `AUTH_VERIFY_MODULE_PINS=1 ./integration/upgrade.sh /path/to/goforj` to also build the same generated sources against two remote module pins. The test creates a stock account with each binary and checks that the newer module restores username and email trimming. It checks every Go source file before and after both builds. [Module pin test](module-pin.sh)

Protected-request recovery extends the server session and writes only the access cookie. Explicit refresh rotates the secret and updates the browser refresh cookie's expiry. This lets the browser receive a delayed recovery response after explicit refresh and keep its new refresh cookie. Each instance retains a bounded, two-second proof of its own last rotation for in-flight protected requests. A request arriving at another instance with a previous refresh cookie must retry with the current browser credential. All participating instances should use the updated adapter before relying on cross-instance revocation.

## Protected request cost

Set `AUTH_MEASURE_REQUESTS=200` for the upgrade run to measure the protected profile route. The test alternates between two local App processes using one SQLite database. It counts queries to the account and session tables from GORM logs. It repeats the requests with the session cache's file path below a regular file, forcing cache I/O to fail. [Measurement script](request-cost.py)

One local run of the original App and the adopted App at module pin `9dba9cd` measured the following warm requests. Latencies include SQL logging and loopback HTTP. The SQL counts describe the cost of checking current eligibility on every request.

| Binary | Session cache | Reads per request | Writes per request | Median | 95th percentile |
| --- | --- | ---: | ---: | ---: | ---: |
| Original | Memory | 0 | 0 | 0.28 ms | 2.49 ms |
| Original | Unavailable | 3 | 0 | 0.21 ms | 0.29 ms |
| Adopted | Memory | 2 | 0 | 0.48 ms | 2.10 ms |
| Adopted | Unavailable | 2 | 0 | 0.19 ms | 0.28 ms |
