#!/bin/sh
# Exercise generated multi-App auth ownership against shared and independent SQLite schemas.
set -eu
if [ "$#" -ne 1 ]; then
  echo "usage: $0 PRIVATE_FRAMEWORK_CHECKOUT" >&2
  exit 2
fi
exec python3 - "$1" <<'PY'
from contextlib import contextmanager
from http.cookies import SimpleCookie
import socket
import time
import urllib.error
import urllib.request
import hashlib
import json
import re
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile


def run(arguments, cwd, env):
    """Report failed generated commands while keeping their environment private."""
    result = subprocess.run([str(value) for value in arguments], cwd=cwd, env=env, text=True, capture_output=True)
    if result.returncode:
        sys.stderr.write(result.stdout)
        sys.stderr.write(result.stderr)
        raise RuntimeError(f"{arguments[0]} {arguments[1]} failed with exit status {result.returncode}")
    return result.stdout


def query(database, statement):
    """Read persisted behavior from the fixture's actual SQLite database."""
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
        return connection.execute(statement).fetchall()


def migration_hashes(project):
    """Check that rerender leaves every seeded migration byte unchanged."""
    return {str(path.relative_to(project)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (project / "migrations").rglob("*.go")}


def schedule_test(package, module):
    """Inspect each generated App's ordinary schedule registry without running its jobs."""
    return f'''package {package}
import (
 "testing"
 "github.com/goforj/scheduler/v2"
 "{module}/internal/auth"
 "{module}/internal/schedules"
)
// TestAuthSchemaScheduleOwner checks the generated registry's actual registered jobs.
func TestAuthSchemaScheduleOwner(t *testing.T) {{
 engine := scheduler.New()
 defer engine.Stop()
 schedule := &schedules.Scheduler{{Scheduler: engine}}
 registry := &ScheduleRegistry{{appSchedules: schedules.NewAppSchedules(), authService: &auth.Service{{}}}}
 if err := registry.Register(schedule); err != nil {{ t.Fatal(err) }}
 count := 0
 for _, job := range engine.Jobs() {{ if job.Name() == "auth:sessions:cleanup" {{ count++ }} }}
 want := 0
 if AuthOwnsSchema {{ want = 1 }}
 if count != want {{ t.Fatalf("auth cleanup jobs = %d, want %d", count, want) }}
}}
'''


@contextmanager
def serve(binary, project, env, log):
    """Exercise normal HTTP entry points while keeping subprocess lifetime bounded."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with log.open("w") as output:
        process = subprocess.Popen([str(binary), "http:serve", "--host", "127.0.0.1", "--port", str(port)], cwd=project, env=env, stdout=output, stderr=output)
        base = f"http://127.0.0.1:{port}"
        try:
            deadline = time.monotonic() + 20
            while True:
                if process.poll() is not None:
                    raise RuntimeError("generated HTTP process exited during startup: " + log.read_text())
                try:
                    with urllib.request.urlopen(base + "/-/health", timeout=1) as response:
                        if response.status == 200:
                            break
                except (OSError, urllib.error.URLError):
                    pass
                if time.monotonic() >= deadline:
                    raise RuntimeError("generated HTTP process did not become healthy")
                time.sleep(0.1)
            yield base
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def signup_policy(app, dashboard):
    """Keep admission in each App's owner source while trusted operator creation remains available."""
    payload = {"username": "public_signup", "display_name": "Public Signup", "email": "public-signup@example.test", "password": "Fixture-Account-Password-123!"}
    for endpoint, expected in ((dashboard + "/dashboard/v1/auth/register", 403), (app + "/api/v1/auth/register", 200)):
        request = urllib.request.Request(endpoint, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                actual = response.status
        except urllib.error.HTTPError as error:
            actual = error.code
        if actual != expected:
            raise RuntimeError(f"App-local signup returned {actual}, expected {expected}")


def shared_browser_cookie(app, dashboard, staff):
    """Verify session sharing is deliberate and an isolated App rejects the shared browser credential."""
    payload = json.dumps({"login": "alice", "password": "Fixture-Account-Password-123!"}).encode()
    request = urllib.request.Request(app + "/api/v1/auth/login", data=payload, headers={"Content-Type": "application/json"})
    cookies = SimpleCookie()
    with urllib.request.urlopen(request, timeout=5) as response:
        for value in response.headers.get_all("Set-Cookie", []):
            cookies.load(value)
    if "auth_access" not in cookies or "auth_refresh" not in cookies:
        raise RuntimeError("owner login did not issue browser session cookies")
    header = "; ".join(f"{name}={cookies[name].value}" for name in ("auth_access", "auth_refresh"))
    with urllib.request.urlopen(urllib.request.Request(dashboard + "/dashboard/v1/auth/me", headers={"Cookie": header}), timeout=5) as response:
        if response.status != 200 or b"alice@example.test" not in response.read():
            raise RuntimeError("shared App did not authenticate the owning App's browser session")
    profile = urllib.request.Request(app + "/api/v1/auth/profile", data=b"{}", headers={"Cookie": header, "Content-Type": "application/json"})
    with urllib.request.urlopen(profile, timeout=5) as response:
        if json.loads(response.read()) != {"marker": "owned-profile"}:
            raise RuntimeError("App-owned profile replacement did not handle the normal protected route")
    refresh = urllib.request.Request(staff + "/api/v1/auth/refresh", data=b"{}", headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(refresh, timeout=5) as response:
        if json.loads(response.read()) != {"marker": "owned-refresh"}:
            raise RuntimeError("App-owned refresh replacement did not match its public metadata")
    try:
        urllib.request.urlopen(urllib.request.Request(staff + "/api/v1/auth/me", headers={"Cookie": header}), timeout=5)
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise RuntimeError(f"isolated App returned {error.code}, expected 401")
    else:
        raise RuntimeError("isolated App accepted the shared browser session")


def selected_pool_test(module):
    """Verify only the active auth owner's default stream follows DB_DEFAULT."""
    return f'''package migrations
import (
 "context"
 "path/filepath"
 "testing"
 "{module}/internal/resources/database"
 "github.com/goforj/goforj/migrate"
)
// TestAuthSelectedPool checks owner, named connection, and non-owning App stream resolution.
func TestAuthSelectedPool(t *testing.T) {{
 t.Setenv("DB_DRIVER", "sqlite")
 t.Setenv("DB_SQLITE_DATABASE", filepath.Join(t.TempDir(), "fallback.db"))
 t.Setenv("DB_DEFAULT", "selected")
 t.Setenv("DB_SELECTED_DRIVER", "sqlite")
 t.Setenv("DB_SELECTED_SQLITE_DATABASE", filepath.Join(t.TempDir(), "selected.db"))
 t.Setenv("FORJ_APP", "staff")
 db := database.NewConnections(nil)
 t.Cleanup(func() {{ _ = db.Close(context.Background()) }})
 selected, err := db.Default()
 if err != nil {{ t.Fatal(err) }}
 actual, err := migrationDatabaseConnection(db, migrate.Stream{{App:"staff", Connection:"default", DatabaseConnection:"staff"}})
 if err != nil || actual != selected {{ t.Fatalf("owner default stream did not select DB_DEFAULT: %v",err) }}
 named, err := db.Connection("staff_archive")
 if err != nil {{ t.Fatal(err) }}
 actual, err = migrationDatabaseConnection(db, migrate.Stream{{App:"staff",Connection:"archive",DatabaseConnection:"staff_archive"}})
 if err != nil || actual != named {{ t.Fatalf("named stream changed its pool: %v",err) }}
 t.Setenv("FORJ_APP", "dashboard")
 ordinary, err := db.Connection("dashboard")
 if err != nil {{ t.Fatal(err) }}
 actual, err = migrationDatabaseConnection(db,migrate.Stream{{App:"dashboard",Connection:"default",DatabaseConnection:"dashboard"}})
 if err != nil || actual != ordinary {{ t.Fatalf("consumer stream changed its pool: %v",err) }}
}}
'''


def compatibility_route_test():
    """Keep the original controller route API correct for direct callers."""
    return '''package auth
import "testing"
// TestAuthCompatibilityRouteSelection preserves the old controller's runtime provider gate.
func TestAuthCompatibilityRouteSelection(t *testing.T) {
 service := &Service{providers: &OAuthProviders{Policy: OAuthProviderPolicy{Enabled:true}}}
 controller := NewController(service)
 local, oauth := controller.LocalRoutes(), controller.OAuthRoutes()
 enabled := controller.Routes()
 if len(enabled) != len(local)+len(oauth) { t.Fatal("direct controller lost enabled routes") }
 service.providers.Policy.Enabled=false
 disabled := controller.Routes()
 if len(disabled) != len(local) { t.Fatal("direct controller exposed disabled OAuth routes") }
 for i := range local { if local[i].Path()!=disabled[i].Path() { t.Fatal("direct controller changed local route order") } }
}
'''


def schema_body(document, schema):
    """Follow local component references when checking an owned handler's response."""
    while "$ref" in schema:
        schema = document["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]]
    return schema


def verify_api_contract(project, name, route_table):
    """Compare actual registered auth routes with published OpenAPI and the selected handler policy."""
    path = project / "build" / ("openapi.json" if name == "app" else name + "/openapi.json")
    document = json.loads(path.read_text())
    indexed = {(method.upper(), path) for path, item in document["paths"].items() if "/auth/" in path for method in item if method in {"get", "post", "put", "patch", "delete", "head", "options", "trace"}}
    registered = set()
    for line in re.sub(r"\x1b\[[0-9;]*m", "", route_table).splitlines():
        columns = line.split("|")
        if len(columns) < 4 or "/auth/" not in columns[1]:
            continue
        route = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", columns[1].strip())
        for method in re.findall(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\b", columns[2]):
            registered.add((method, route))
    if indexed != registered:
        raise RuntimeError(f"{name} registered/OpenAPI auth route mismatch: indexed={indexed}, registered={registered}")
    if name == "status":
        if indexed or document.get("components", {}).get("securitySchemes"):
            raise RuntimeError("non-auth App inherited authentication metadata")
        return
    prefix = "/dashboard/v1" if name == "dashboard" else "/api/v1"
    operations = document["paths"]
    cookies = [{"authAccess": []}, {"authRefresh": []}]
    if operations[prefix + "/auth/me"]["get"].get("security") != cookies:
        raise RuntimeError(f"{name} protected /me lost exact cookie security")
    if operations[prefix + "/auth/login"]["post"].get("security"):
        raise RuntimeError(f"{name} login inherited cookie security")
    expected_refresh = None if name == "staff" else [{"authRefresh": []}]
    if operations[prefix + "/auth/refresh"]["post"].get("security") != expected_refresh:
        raise RuntimeError(f"{name} refresh metadata does not match its selected handler")
    if name == "dashboard" and operations[prefix + "/auth/oauth/{provider}/link/start"]["get"].get("security") != cookies:
        raise RuntimeError("OAuth linking lost its actual authentication middleware")
    if name == "app":
        operation = operations[prefix + "/auth/profile"]["post"]
        body = operation["responses"]["200"]["content"]["application/json"]["schema"]
        if "marker" not in schema_body(document, body).get("properties", {}) or operation.get("security") != cookies:
            raise RuntimeError("owned profile replacement lost response schema or explicit middleware")


def main():
    framework = Path(sys.argv[1]).resolve(strict=True)
    env = os.environ.copy()
    env.update(GOWORK="off", GOCACHE="/tmp/gocache", TMPDIR="/tmp", NO_COLOR="1")
    env.setdefault("GOMODCACHE", "/tmp/gomodcache")
    env["GOPRIVATE"] = ",".join(value for value in (env.get("GOPRIVATE", ""), "github.com/goforj/auth") if value)
    if shutil.which("wire", path=env.get("PATH")) is None:
        raise RuntimeError("repository-pinned Wire must be available on PATH")
    with tempfile.TemporaryDirectory(prefix="goforj-auth-multi-app-", dir="/tmp") as temporary:
        trial = Path(temporary)
        binary = trial / "forj"
        run(["go", "build", "-o", binary, "./cmd/forj"], framework, env)
        project = trial / "project"
        project.mkdir()
        module = "example.com/authownership"
        components = ["cli", "auth", "web_api", "database_sqlite", "scheduler"]
        config = {
            "project_name": "AuthOwnership", "module_name": module,
            "render": {"auth_module": True, "components": components, "starter_kit": "none",
                       "agent_guidance": "none", "module_replaces": {
                           "github.com/goforj/goforj": str(framework)}},
            "apps": {
                "dashboard": {"components": components + ["oauth"], "starter_kit": "none", "auth_schema_owner": "app"},
                "staff": {"components": components, "starter_kit": "none", "auth_schema_owner": "staff"},
                "status": {"components": ["cli", "web_api"], "starter_kit": "none"},
            },
        }
        named_apps = config.pop("apps")
        (project / ".goforj.yml").write_text(json.dumps(config))
        run([binary, "render"], project, env)
        users = project / "internal/users"
        selected_auth = Path(run(["go", "list", "-m", "-f", "{{.Dir}}", "github.com/goforj/auth"], project, env).strip())
        starters = selected_auth / "goforj/publish/models/internal/users"
        if (users / "user.go").read_bytes() != (starters / "user.go").read_bytes():
            raise RuntimeError("fresh auth render diverged from the selected module's user.go")
        if (users / "repository.go").exists():
            raise RuntimeError("fresh auth render created a separate repository.go")
        owned_model = users / "account.go"
        (users / "user.go").rename(owned_model)
        owned_source = owned_model.read_text().replace("type User struct {", 'type User struct {\n\tWorkspaceLabel string `gorm:"-" json:"-"`', 1)
        owned_model.write_text(owned_source)
        run(["gofmt", "-w", owned_model], project, env)
        single_binary = trial / "app-single"
        run([binary, "build", "-o", single_binary], project, env)
        single_env = env.copy()
        single_env.update(APP_ENV="local", API_JWT_SECRET_KEY="single-disposable-signing-key-0123456789", DB_DRIVER="sqlite", DB_DSN="", DB_DATABASE="", DB_SQLITE_DATABASE=str(trial / "single.db"), AUTH_BOOTSTRAP_USERNAME="", AUTH_BOOTSTRAP_EMAIL="", AUTH_BOOTSTRAP_PASSWORD="")
        for key in ("FORJ_APP", "FORJ_COMMAND_PREFIX", "DB_DEFAULT"):
            single_env.pop(key, None)
        run([single_binary, "migrate"], project, single_env)
        run([single_binary, "auth:create-user", "--username", "single_user", "--email", "single@example.test", "--password", "Fixture-Account-Password-123!"], project, single_env)
        if query(trial / "single.db", "SELECT username FROM users") != [("single_user",)]:
            raise RuntimeError("ordinary single-App entry point failed before adding named Apps")
        preserved = {}
        for path in [project / "app/auth.go", *sorted((project / "internal/users").glob("*.go"))]:
            source = path.read_bytes() + b"\n// Project-owned source must survive adding an OAuth App.\n"
            path.write_bytes(source)
            preserved[path] = source
        config["apps"] = named_apps
        (project / ".goforj.yml").write_text(json.dumps(config))
        run([binary, "render"], project, env)
        selected = json.loads(run(["go", "list", "-m", "-json", "github.com/goforj/auth"], project, env))
        if selected.get("Replace") is not None:
            raise RuntimeError("multi-App acceptance must use the pinned remote auth module")
        private_version = selected["Version"]
        for path, expected in preserved.items():
            if path.read_bytes() != expected:
                raise RuntimeError(f"adding named OAuth App rewrote Project source: {path.relative_to(project)}")
        # The Project's route policy remains ordinary owner source and survives render.
        routes = project / "app/dashboard/routes.go"
        source = routes.read_text()
        if 'routes.Group("/api/v1")' not in source:
            raise RuntimeError("dashboard route seed no longer matches the supported fixture")
        routes.write_text(source.replace('routes.Group("/api/v1")', 'routes.Group("/dashboard/v1")'))
        dashboard_provider = project / "app/dashboard/auth.go"
        policy = dashboard_provider.read_text()
        if "bindings.AllowSignup = true" not in policy:
            raise RuntimeError("dashboard provider no longer exposes the supported signup policy")
        dashboard_provider.write_text(policy.replace("bindings.AllowSignup = true", "bindings.AllowSignup = false"))
        root_routes = project / "app/auth_routes.go"
        root_source = root_routes.read_text()
        if '"/auth/profile", authController.UpdateProfile' not in root_source:
            raise RuntimeError("owned profile route seed changed")
        root_routes.write_text(root_source.replace('"/auth/profile", authController.UpdateProfile', '"/auth/profile", ownedProfile') + '\n// ownedProfile replaces one standard handler while its route retains authentication.\nfunc ownedProfile(r web.Context) error { return r.JSON(http.StatusOK, OwnedProfile{Marker: "owned-profile"}) }\n// OwnedProfile exposes only the App-selected response fields.\ntype OwnedProfile struct { Marker string `json:"marker"` }\n')
        staff_routes = project / "app/staff/auth_routes.go"
        staff_source = staff_routes.read_text()
        if '"/auth/refresh", authController.Refresh' not in staff_source:
            raise RuntimeError("owned refresh route seed changed")
        staff_routes.write_text(staff_source.replace('"/auth/refresh", authController.Refresh', '"/auth/refresh", ownedRefresh') + '\n// ownedRefresh demonstrates a replacement whose policy must not be inferred from its path.\nfunc ownedRefresh(r web.Context) error { return r.JSON(http.StatusOK, map[string]any{"marker": "owned-refresh"}) }\n')
        owned_routes = {path: path.read_bytes() for path in (root_routes, staff_routes)}
        before = migration_hashes(project)
        run([binary, "render"], project, env)
        if any(path.read_bytes() != source for path, source in owned_routes.items()):
            raise RuntimeError("rerender rewrote App-owned handler replacements")
        if (users / "user.go").exists() or owned_model.read_bytes() != preserved[owned_model]:
            raise RuntimeError("adding Apps or rerendering replaced the Project's renamed account model")
        if migration_hashes(project) != before:
            raise RuntimeError("rerender rewrote migration history")
        if list((project / "migrations/dashboard").glob("**/*auth*.go")):
            raise RuntimeError("shared consumer received duplicate auth migrations")
        for owner in ("app", "staff"):
            files = list((project / f"migrations/{owner}/default").glob("*auth*.go"))
            expected = 11 if owner == "app" else 8
            if len(files) != expected:
                raise RuntimeError(f"{owner} should own {expected} auth migrations for its consumers")
        for name, appdir, package in (("app", "app", "app"), ("dashboard", "app/dashboard", "dashboardapp"), ("staff", "app/staff", "staffapp")):
            run([binary, *([] if name == "app" else [name]), "build", "-o", trial / name], project, env)
            (project / appdir / "auth_ownership_fixture_test.go").write_text(schedule_test(package, module))
        run([binary, "status", "build", "-o", trial / "status"], project, env)
        run([trial / "app", "migrate"], project, single_env)
        run([trial / "app", "auth:create-user", "--username", "single_after", "--email", "single-after@example.test", "--password", "Fixture-Account-Password-123!"], project, single_env)
        if query(trial / "single.db", "SELECT username FROM users ORDER BY username") != [("single_after",), ("single_user",)]:
            raise RuntimeError("adding named OAuth Apps changed the default App's existing accounts")
        run(["go", "test", "./app", "./app/dashboard", "./app/staff", "-run", "^TestAuthSchemaScheduleOwner$", "-count=1"], project, env)
        (project / "internal/auth/route_compatibility_fixture_test.go").write_text(compatibility_route_test())
        run(["go", "test", "./internal/auth", "-run", "^TestAuthCompatibilityRouteSelection$", "-count=1"], project, env)
        (project / "migrations/selected_pool_fixture_test.go").write_text(selected_pool_test(module))
        run(["go", "test", "./migrations", "-run", "^TestAuthSelectedPool$", "-count=1"], project, env)

        shared, isolated = trial / "shared.db", trial / "staff.db"
        runtime = env.copy()
        runtime.update(
            APP_ENV="local", API_JWT_SECRET_KEY="shared-disposable-signing-key-0123456789",
            STAFF_API_JWT_SECRET_KEY="isolated-disposable-signing-key-9876543210",
            DB_DRIVER="sqlite", DB_DSN="", DB_DATABASE="", DB_SQLITE_DATABASE=str(shared),
            STAFF_DB_DRIVER="sqlite", STAFF_DB_SQLITE_DATABASE=str(trial / "unused-staff-default.db"),
            STAFF_DB_DEFAULT="staff_records", DB_STAFF_RECORDS_DRIVER="sqlite", DB_STAFF_RECORDS_SQLITE_DATABASE=str(isolated),
            CACHE_PREFIX="shared-auth", DASHBOARD_CACHE_PREFIX="dashboard-auth", STAFF_CACHE_PREFIX="staff-auth",
            AUTH_COOKIE_SECURE="false",
            AUTH_BOOTSTRAP_USERNAME="", AUTH_BOOTSTRAP_EMAIL="", AUTH_BOOTSTRAP_PASSWORD="",
        )
        for key in ("FORJ_APP", "FORJ_COMMAND_PREFIX", "DB_DEFAULT"):
            runtime.pop(key, None)
        run([trial / "app", "migrate", "--step", "7"], project, runtime)
        with sqlite3.connect(shared) as connection:
            connection.executescript("""
INSERT INTO users(id,username,email,password_hash) VALUES(900,'legacy','legacy@example.test','fixture-hash');
INSERT INTO auth_password_resets(user_id,token_hash,expires_at) VALUES(900,'legacy-reset','2099-01-01');
INSERT INTO auth_email_verifications(user_id,token_hash,expires_at) VALUES(900,'legacy-verification','2099-01-01');
INSERT INTO auth_sessions(id,user_id,refresh_token_hash,expires_at) VALUES('preserved-session',900,'fixture-refresh-hash','2099-01-01');
INSERT INTO auth_oauth_states(provider,state,code_verifier,expires_at) VALUES('github','legacy-oauth','legacy-verifier','2099-01-01');
""")
        run([trial / "app", "migrate"], project, runtime)
        run([trial / "staff", "migrate"], project, runtime)
        run([trial / "dashboard", "migrate"], project, runtime)
        for table in ("auth_password_resets", "auth_email_verifications", "auth_oauth_states"):
            if query(shared, f"SELECT COUNT(*) FROM {table} WHERE used_at IS NULL") != [(0,)]:
                raise RuntimeError("forward migration retained unknown legacy grants")
        if query(shared, "SELECT id FROM auth_sessions") != [("preserved-session",)]:
            raise RuntimeError("forward migration changed the existing session")
        # Reapplying migrations proves history prevents repeated ALTERs and expiration.
        for name in ("app", "dashboard", "staff"):
            run([trial / name, "migrate"], project, runtime)
        owner_runtime = runtime.copy()
        owner_runtime.update(AUTH_BOOTSTRAP_USERNAME="root_admin", AUTH_BOOTSTRAP_EMAIL="root@example.test", AUTH_BOOTSTRAP_PASSWORD="Fixture-Owner-Password-123!")
        consumer_runtime = runtime.copy()
        consumer_runtime.update(AUTH_BOOTSTRAP_USERNAME="unwanted_admin", AUTH_BOOTSTRAP_EMAIL="unwanted@example.test", AUTH_BOOTSTRAP_PASSWORD="Fixture-Owner-Password-123!")
        staff_runtime = runtime.copy()
        staff_runtime.update(STAFF_AUTH_BOOTSTRAP_USERNAME="staff_admin", STAFF_AUTH_BOOTSTRAP_EMAIL="staff@example.test", STAFF_AUTH_BOOTSTRAP_PASSWORD="Fixture-Owner-Password-123!")
        for name, username, invocation in (("app", "alice", owner_runtime), ("dashboard", "bob", consumer_runtime), ("staff", "carol", staff_runtime)):
            run([trial / name, "auth:create-user", "--username", username, "--email", username + "@example.test", "--password", "Fixture-Account-Password-123!"], project, invocation)
            routes = run([trial / name, "route:list"], project, runtime)
            verify_api_contract(project, name, routes)
            prefix = "/dashboard/v1" if name == "dashboard" else "/api/v1"
            if prefix + "/auth/login" not in routes:
                raise RuntimeError(f"{name} lost its App-owned auth route policy")
            if ("/auth/oauth/" in routes) != (name == "dashboard"):
                raise RuntimeError(f"{name} inherited a sibling App\'s OAuth route policy")
        if query(shared, "SELECT username FROM users ORDER BY username") != [("alice",), ("bob",), ("legacy",), ("root_admin",)]:
            raise RuntimeError("shared Apps did not use one schema and one bootstrap owner")
        if query(isolated, "SELECT username FROM users ORDER BY username") != [("carol",), ("staff_admin",)]:
            raise RuntimeError("independent App did not use its own database and bootstrap owner")
        if (trial / "unused-staff-default.db").exists():
            raise RuntimeError("named owner ignored its selected DB_DEFAULT pool")
        for database, count in ((shared, 11), (isolated, 8)):
            if query(database, "SELECT COUNT(*) FROM migrations") != [(count,)]:
                raise RuntimeError("auth migration IDs were not applied exactly once per schema")
        status_routes = run([trial / "status", "route:list"], project, runtime)
        verify_api_contract(project, "status", status_routes)
        if "/auth/" in status_routes:
            raise RuntimeError("non-auth App inherited authentication routes")
        with serve(trial / "app", project, runtime, trial / "app.log") as app_url, serve(trial / "dashboard", project, runtime, trial / "dashboard.log") as dashboard_url, serve(trial / "staff", project, runtime, trial / "staff.log") as staff_url:
            shared_browser_cookie(app_url, dashboard_url, staff_url)
            signup_policy(app_url, dashboard_url)
        run([trial / "staff", "migrate:rollback", "--step", "1"], project, runtime)
        if query(isolated, "SELECT COUNT(*) FROM migrations") != [(7,)] or query(shared, "SELECT COUNT(*) FROM migrations") != [(11,)]:
            raise RuntimeError("named owner rollback did not stay on the selected DB_DEFAULT pool")
        run([trial / "staff", "migrate"], project, runtime)
        if query(isolated, "SELECT COUNT(*) FROM migrations") != [(8,)]:
            raise RuntimeError("named owner could not reapply its selected-pool migration")
        print(f"Remote auth module: {private_version} (no replacement).")
        print("PASS: normal forj builds publish exact per-App OpenAPI, including owned handler/schema/security replacements.")
        print("PASS: single-App user creation survives adding named OAuth Apps with unchanged App and user source.")
        print("PASS: shared Apps accept the same browser session; the isolated App rejects it.")
        print("PASS: App-owned signup policy returns 200 vs 403 independently, with operator provisioning preserved.")
        print("PASS: only dashboard exposes OAuth; Auth-only and non-auth App binaries build cleanly.")
        print("PASS: app/dashboard share one schema owner; staff owns an independent schema.")
        print("PASS: migrations, bootstrap, cleanup registration, App route policy, and source preservation.")
        print("PASS: unknown legacy grants expired; the existing session survived; fresh and repeated migrations succeeded.")


try:
    main()
except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
    print(f"multi-app: {error}", file=sys.stderr)
    sys.exit(1)
PY
