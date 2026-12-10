# Browser upgrade test

This test keeps one Chromium browser open while replacing a generated SQLite App with a build that imports the private session module. The same database and signing key are used by both processes. The test checks access-only authentication, refresh rotation, rejection of the old refresh cookie, and revocation after logout.

Use a disposable GoForj worktree at commit `12e884e2ea57a634cde7a32a8f9fe8e4cacf9508`. The patch in this directory is a private integration fixture for that framework revision. It changes the service template for the second binary only. The GoForj CLI, Wire, Node.js, and Playwright with Chromium are required.

From the auth checkout, set the two checkout paths and create a temporary directory.

```sh
auth_dir="$(pwd)"
framework_dir="/path/to/disposable/goforj-worktree"
trial_dir="$(mktemp -d /tmp/goforj-auth-upgrade.XXXXXX)"
```

Build the original CLI and generate the SQLite App.

```sh
(cd "$framework_dir" && go build -o "$trial_dir/forj" ./cmd/forj)
cd "$trial_dir"
./forj new --no-interaction --name=AuthUpgrade --module=example.com/authupgrade \
  --path="$trial_dir/project" --components=cli,web_api,database_sqlite,auth --starter-kit=none --atlas=skip
cd project
"$trial_dir/forj" build
cp bin/app "$trial_dir/original"
```

Apply the fixture in the disposable framework checkout and build the second App using the checked-out module.

```sh
git -C "$framework_dir" apply --unidiff-zero "$auth_dir/integration/session-integration.patch"
(cd "$framework_dir" && go build -o "$trial_dir/forj-private" ./cmd/forj)
go mod edit -require=github.com/goforj/auth@v0.0.0 -replace="github.com/goforj/auth=$auth_dir"
"$trial_dir/forj-private" render
"$trial_dir/forj-private" build
cp bin/app "$trial_dir/upgraded"
```

Run the browser check with Playwright installed on Node's module path. Set `CHROMIUM_PATH` when using an existing Chrome or Chromium executable. The test creates a fresh temporary SQLite database and random bootstrap credentials.

```sh
node "$auth_dir/integration/browser.cjs" "$trial_dir/project" "$trial_dir/original" "$trial_dir/upgraded"
```
