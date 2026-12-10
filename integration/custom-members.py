"""Run an existing custom members Project through the private renderer and ordinary HTTP handlers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def run(arguments, cwd, env):
    """Keep command diagnostics available without printing process-local credentials."""
    result = subprocess.run([str(value) for value in arguments], cwd=cwd, env=env, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return result.stdout


def port():
    """Allocate an isolated loopback listener for this disposable App."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def request(opener, url, body=None):
    """Exercise the real controller with normal redirects and browser cookie handling."""
    headers = {"Content-Type": "application/json"} if body is not None else {}
    data = json.dumps(body).encode() if body is not None else None
    try:
        response = opener.open(urllib.request.Request(url, data=data, headers=headers), timeout=20)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read().decode()
        return response.status, json.loads(raw) if raw else {}


@contextmanager
def serve(binary, project, env, log):
    """Start only the fixture's App and retain startup output on failure."""
    with log.open("w") as output:
        process = subprocess.Popen([binary, "http:serve", "--host", "127.0.0.1", "--port", env["API_HTTP_PORT"]], cwd=project, env=env, stdout=output, stderr=output)
        try:
            base = "http://127.0.0.1:" + env["API_HTTP_PORT"]
            deadline = time.monotonic() + 30
            while True:
                if process.poll() is not None:
                    raise RuntimeError(log.read_text())
                try:
                    if urllib.request.urlopen(base + "/-/health", timeout=1).status == 200:
                        break
                except (OSError, urllib.error.URLError):
                    pass
                if time.monotonic() > deadline:
                    raise RuntimeError("custom members App startup timed out\n" + log.read_text())
                time.sleep(0.1)
            yield base
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def rows(database, query, parameters=()):
    """Inspect committed Project state independently of auth's compatibility view."""
    with sqlite3.connect(database) as connection:
        return connection.execute(query, parameters).fetchall()


def hashes(paths, root):
    """Compare Project-owned source and every existing migration across adoption and rerender."""
    return {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}


MEMBER_MIGRATION = '''package migrations
import "github.com/goforj/goforj/schema"
// init registers the existing Project migration without changing its identity.
func init(){ Migrations.Add(CreateUsers{}) }
// CreateUsers retains the Project's applied migration identifier while its model is members.Member.
type CreateUsers struct{}
// Up creates the Project-owned member and single-use invitation tables.
func(CreateUsers)Up(s *schema.Editor){
 s.SQL(`CREATE TABLE members (id INTEGER PRIMARY KEY AUTOINCREMENT, handle TEXT NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT '', secret TEXT NOT NULL, enabled BOOLEAN NOT NULL DEFAULT 1, failures INTEGER NOT NULL DEFAULT 0, blocked_until DATETIME, verified_at DATETIME, signed_in_at DATETIME, seen_at DATETIME, organization_id INTEGER NOT NULL CHECK (organization_id > 0), created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)`)
 s.SQL(`CREATE TABLE invitations (code TEXT PRIMARY KEY, address TEXT NOT NULL, organization_id INTEGER NOT NULL, consumed BOOLEAN NOT NULL DEFAULT 0)`)
}
// Down removes only this Project's original account tables.
func(CreateUsers)Down(s *schema.Editor){s.DropTable("invitations");s.DropTable("members")}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("framework", type=Path)
    parser.add_argument("--module", type=Path, help="optional local module replacement")
    parser.add_argument("--keep", action="store_true", help="retain the disposable Project and logs")
    args = parser.parse_args()
    module = Path(__file__).resolve().parents[1]
    fixture = module / "integration/testdata/custommembers"
    temporary = Path(tempfile.mkdtemp(prefix="goforj-custom-members-", dir="/tmp"))
    print("custom members fixture:", temporary, flush=True)
    env = dict(os.environ, GOCACHE="/tmp/gocache", GOMODCACHE="/tmp/gomodcache", GOWORK="off", GOPRIVATE="github.com/goforj/auth")
    try:
        renderer = temporary / "forj"
        run(["go", "build", "-o", renderer, "./cmd/forj"], args.framework.resolve(), env)
        project = temporary / "project"
        run([renderer, "new", "--no-interaction", "--name=CustomMembers", "--module=example.com/custommembers", "--path=" + str(project), "--components=cli,web_api,database_sqlite,auth,oauth", "--starter-kit=none", "--atlas=skip"], temporary, env)
        shutil.copytree(fixture, project, dirs_exist_ok=True)
        injector = project / "app/wire/inject_http_controllers_app.go"
        source = injector.read_text().replace('"example.com/custommembers/internal/auth"', '"example.com/custommembers/internal/auth"\n "example.com/custommembers/internal/members"').replace("auth.NewController,", "auth.NewController,\n members.NewController,")
        injector.write_text(source)
        routes = project / "app/routes.go"
        source = routes.read_text().replace('"example.com/custommembers/internal/auth"', '"example.com/custommembers/internal/auth"\n "example.com/custommembers/internal/members"').replace("authController *auth.Controller,", "authController *auth.Controller,\n membersController *members.Controller,").replace("api.Mount(authController.Routes())", "api.Mount(authController.Routes())\n api.Mount(membersController.Routes())")
        routes.write_text(source)
        account_migrations = list((project / "migrations").rglob("2026_04_09_000001_auth_users.go"))
        if len(account_migrations) != 1:
            raise RuntimeError("expected exactly one existing account migration")
        account_migrations[0].write_text(MEMBER_MIGRATION)
        for migration in (project / "migrations").rglob("[0-9]*.go"):
            if migration != account_migrations[0]:
                migration.write_text(migration.read_text().replace('.References("users", "id")', '.References("members", "id")'))
        run(["gofmt", "-w", "app/auth.go", "app/wire/inject_http_controllers_app.go", "app/routes.go", "internal/members", str(account_migrations[0])], project, env)
        owned = [*sorted((project / "internal/members").glob("*.go")), project / "app/auth.go", injector, routes]
        before = hashes(owned, project)
        migrations_before = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (project / "migrations").rglob("[0-9]*.go")}
        config = project / ".goforj.yml"
        config.write_text(config.read_text().replace("render:\n", "render:\n  auth_module: true\n", 1))
        if args.module:
            run(["go", "mod", "edit", "-replace=github.com/goforj/auth=" + str(args.module.resolve())], project, env)
        for _ in range(2):
            run([renderer, "render"], project, env)
            if hashes(owned, project) != before:
                raise RuntimeError("render changed an existing member model, App provider, binding, or route provider")
            migrations_after = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (project / "migrations").rglob("[0-9]*.go")}
            if any(migrations_after.get(name) != digest for name, digest in migrations_before.items()):
                raise RuntimeError("render changed an existing Project migration")
        selected_module = json.loads(run(["go", "list", "-m", "-json", "github.com/goforj/auth"], project, env))
        if not args.module and selected_module.get("Replace") is not None:
            raise RuntimeError("final custom members validation must select an unreplaced private module")
        print("selected auth module:", selected_module.get("Version", "local replacement"), flush=True)
        binary = temporary / "app"
        run(["go", "build", "-o", binary, "./cmd/app"], project, env)
        database = temporary / "members.sqlite"
        env.update(APP_ENV="local", API_HTTP_PORT=str(port()), APP_URL="", API_JWT_SECRET_KEY=secrets.token_hex(32), DB_DRIVER="sqlite", DB_DSN="", DB_DATABASE="", DB_SQLITE_DATABASE=str(database), AUTH_BOOTSTRAP_USERNAME="", AUTH_BOOTSTRAP_EMAIL="", AUTH_BOOTSTRAP_PASSWORD="", AUTH_COOKIE_SECURE="false", MEMBERS_DELIVERY_OUTBOX=str(temporary / "outbox.jsonl"))
        env["APP_URL"] = "http://127.0.0.1:" + env["API_HTTP_PORT"]
        run([binary, "migrate"], project, env)
        with sqlite3.connect(database) as connection:
            connection.executemany("INSERT INTO invitations (code, address, organization_id) VALUES (?, ?, ?)", [("invite-42", "member@example.test", 42), ("duplicate", "other@example.test", 43), ("concurrent", "concurrent@example.test", 45)])
        password = "Fixture-1" + secrets.token_urlsafe(24) + "!"
        replacement = "Replacement-1" + secrets.token_urlsafe(24) + "!"
        jar = CookieJar()
        browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        with serve(binary, project, env, temporary / "server.log") as base:
            api = base + "/api/v1"
            signup = dict(username="public", display_name="Public", email="public@example.test", password=password)
            assert request(browser, api + "/auth/register", signup)[0] == 403
            assert request(browser, api + "/auth/oauth/fixture/start?next=/-/health")[0] == 403
            assert rows(database, "SELECT count(*) FROM members") == [(0,)]
            run([binary, "auth:create-user", "--username", "operator", "--email", "operator@example.test", "--password", password], project, env)
            assert rows(database, "SELECT organization_id FROM members WHERE handle='operator'") == [(7,)]
            enrollment = dict(invite_code="invite-42", username="member", email="wrong@example.test", password=password, organization_id=999)
            assert request(browser, api + "/members/enroll", enrollment)[0] == 409
            assert rows(database, "SELECT consumed FROM invitations WHERE code='invite-42'") == [(0,)]
            enrollment["email"] = "member@example.test"
            assert request(browser, api + "/members/enroll", enrollment)[0] == 201
            assert request(browser, api + "/members/enroll", enrollment)[0] == 409
            duplicate = dict(enrollment, invite_code="duplicate", email="other@example.test")
            assert request(browser, api + "/members/enroll", duplicate)[0] == 409
            assert rows(database, "SELECT consumed FROM invitations WHERE code='duplicate'") == [(0,)]
            concurrent = dict(enrollment, invite_code="concurrent", username="concurrent", email="concurrent@example.test")
            with ThreadPoolExecutor(max_workers=2) as executor:
                statuses = list(executor.map(lambda _: request(urllib.request.build_opener(), api + "/members/enroll", concurrent)[0], range(2)))
            assert sorted(statuses) == [201, 409]
            assert request(browser, api + "/auth/login", dict(login="member", password=password))[0] == 200
            status, profile = request(browser, api + "/auth/me")
            assert status == 200 and profile["user"]["username"] == "member" and "organization_id" not in profile["user"]
            status, domain = request(browser, api + "/members/self")
            assert status == 200 and domain["organization_id"] == 42
            assert request(browser, api + "/auth/refresh", {})[0] == 200
            assert request(browser, api + "/auth/profile", dict(display_name="Orbit Member", email="updated@example.test"))[0] == 200
            status, verification = request(browser, api + "/auth/email-verification/request", {})
            assert status == 200 and verification["verification_token"]
            assert request(browser, api + "/auth/email-verification/confirm", dict(token=verification["verification_token"]))[0] == 200
            assert request(browser, api + "/auth/oauth/fixture/link/start?next=/-/health")[0] == 200
            assert request(browser, api + "/auth/logout", {})[0] == 200
            assert request(browser, api + "/auth/oauth/fixture/start?next=/-/health")[0] == 200
            assert request(browser, api + "/auth/me")[0] == 200
            status, recovery = request(browser, api + "/auth/password-reset/request", dict(login="member"))
            assert status == 200 and recovery["reset_token"]
            assert request(browser, api + "/auth/password-reset/confirm", dict(token=recovery["reset_token"], new_password=replacement))[0] == 200
            assert request(browser, api + "/auth/me")[0] == 401
            assert request(browser, api + "/auth/login", dict(login="member", password=password))[0] == 401
            assert request(browser, api + "/auth/login", dict(login="member", password=replacement))[0] == 200
        assert rows(database, "SELECT organization_id, name, address FROM members WHERE handle='member'") == [(42, "Orbit Member", "updated@example.test")]
        assert rows(database, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='users'") == [(0,)]
        outbox = [json.loads(line) for line in (temporary / "outbox.jsonl").read_text().splitlines()]
        assert any(message["subject"] == "Orbit password recovery" and message["recipient"] == "updated@example.test" for message in outbox)
        assert hashes(owned, project) == before
        print("Passed existing members preservation, invitation rollback/single-use/concurrency, normal login/profile/verification/reset handlers, closed local/OAuth signup, explicit provider linking, existing provider login, branded delivery, and credential revocation.")
    finally:
        if not args.keep:
            shutil.rmtree(temporary)


if __name__ == "__main__":
    main()
