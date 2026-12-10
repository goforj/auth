# Browser upgrade test

One Chromium browser signs in on a generated SQLite App and keeps its cookies while the binary changes. Two upgraded processes then share the database and signing key. The test checks access-only authentication, simultaneous refresh requests with one winner, rejection of the superseded cookie, and immediate revocation on the other process.

Run the script with a GoForj checkout at commit `12e884e2ea57a634cde7a32a8f9fe8e4cacf9508`. It builds both binaries under `/tmp`, applies the private patch to a disposable copy of the framework templates, and runs the generated SQLite auth tests. Wire must be on the executable search path. Node.js must be able to resolve Playwright. Install its Chromium browser or set `CHROMIUM_PATH` to an existing Chrome or Chromium executable.

```sh
./integration/upgrade.sh /path/to/goforj
```

Each instance keeps a bounded, two-second proof of its own last rotation for in-flight protected requests. A request arriving at another instance with a previous refresh cookie must retry with the current browser credential. The database remains authoritative for active and revoked sessions. All participating instances should use the updated adapter before relying on these guarantees.
