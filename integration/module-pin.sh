#!/bin/sh
# Prove a private auth dependency upgrade changes behavior without regenerating Project source.
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: $0 ADOPTED_PROJECT" >&2
  exit 2
fi

exec python3 - "$1" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

MODULE = "github.com/goforj/auth"
VERSIONS = (
    ("before", "v0.0.0-20261210060612-ea6b08be6734", (" alice ", " alice@example.test ")),
    ("after", "v0.0.0-20261210060632-9dba9cd0dbc9", ("alice", "alice@example.test")),
)
IGNORED = {".git", "node_modules", "bin"}


def source_digests(root):
    """Identify every Go source file, including generated Wire and migration source."""
    result = {}
    for directory, children, files in os.walk(root):
        children[:] = sorted(name for name in children if name not in IGNORED)
        for name in sorted(files):
            if name.endswith(".go"):
                path = Path(directory) / name
                result[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def run(arguments, cwd, env):
    """Surface command failures without printing the process environment."""
    result = subprocess.run(arguments, cwd=cwd, env=env, text=True, capture_output=True)
    if result.returncode:
        sys.stderr.write(result.stdout)
        sys.stderr.write(result.stderr)
        raise RuntimeError(f"{arguments[0]} {arguments[1]} failed with exit status {result.returncode}")
    return result.stdout


def selected_module(project, env, version):
    """Require the exact remote module revision, with no local or remote replacement."""
    selected = json.loads(run(["go", "list", "-m", "-json", MODULE], project, env))
    if selected.get("Version") != version or selected.get("Replace") is not None:
        raise RuntimeError(f"expected unreplaced {MODULE}@{version}")


def verify_source(project, expected):
    """Reject any source mutation, including accidental regeneration during a build."""
    if source_digests(project) != expected:
        raise RuntimeError("generated Project Go source changed during the module-only upgrade")


def main():
    project = Path(sys.argv[1]).resolve(strict=True)
    service = project / "internal/auth/service.go"
    if not (project / "go.mod").is_file() or not service.is_file():
        raise RuntimeError("argument must be an existing generated GoForj Project with auth")
    if "github.com/goforj/auth/authgorm" not in service.read_text():
        raise RuntimeError("Project must already use the extracted auth enrollment adapter")
    if not (project / "app/wire/wire_gen.go").is_file():
        raise RuntimeError("Project must already contain generated app/wire/wire_gen.go")
    original = source_digests(project)
    env = os.environ.copy()
    env["GOWORK"] = "off"
    private = env.get("GOPRIVATE", "")
    env["GOPRIVATE"] = ",".join(value for value in (private, MODULE) if value)

    with tempfile.TemporaryDirectory(prefix="goforj-auth-module-pin-", dir="/tmp") as temporary:
        trial = Path(temporary)
        copied = trial / "project"
        shutil.copytree(project, copied, ignore=shutil.ignore_patterns(*IGNORED))
        verify_source(copied, original)
        manifest = json.loads(run(["go", "mod", "edit", "-json"], copied, env))
        for replacement in manifest.get("Replace") or []:
            old, new = replacement["Old"], replacement["New"]
            selector = old["Path"] + ("@" + old["Version"] if old.get("Version") else "")
            if old["Path"] == MODULE:
                if new.get("Version"):
                    raise RuntimeError("auth has a remote replacement; provide a Project without that override")
                run(["go", "mod", "edit", "-dropreplace=" + selector], copied, env)
            elif not new.get("Version") and not Path(new["Path"]).is_absolute():
                target = (project / new["Path"]).resolve()
                run(["go", "mod", "edit", f"-replace={selector}={target}"], copied, env)

        for label, version, expected in VERSIONS:
            run(["go", "mod", "edit", f"-require={MODULE}@{version}"], copied, env)
            run(["go", "mod", "download", MODULE], copied, env)
            selected_module(copied, env, version)
            binary = trial / ("app-" + label)
            run(["go", "build", "-mod=mod", "-o", str(binary), "./cmd/app"], copied, env)
            selected_module(copied, env, version)
            verify_source(copied, original)

            database = trial / (label + ".db")
            runtime = env.copy()
            runtime.update(
                APP_ENV="local",
                API_JWT_SECRET_KEY="module-pin-disposable-static-signing-key-0123456789",
                DB_DRIVER="sqlite", DB_DSN="", DB_DATABASE="", DB_SQLITE_DATABASE=str(database),
                AUTH_BOOTSTRAP_USERNAME="", AUTH_BOOTSTRAP_EMAIL="", AUTH_BOOTSTRAP_PASSWORD="",
                AUTH_COOKIE_SECURE="false",
            )
            run([str(binary), "migrate"], copied, runtime)
            run([
                str(binary), "auth:create-user", "--username", " alice ",
                "--email", " alice@example.test ", "--password", "ModulePin-Fixture-Password-123!",
            ], copied, runtime)
            with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
                rows = connection.execute("SELECT username, email FROM users ORDER BY id").fetchall()
            if rows != [expected]:
                raise RuntimeError(f"{label}: expected identifiers {expected!r}, got {rows!r}")
            print(f"{label} {version}: username={rows[0][0]!r}, email={rows[0][1]!r}", flush=True)
            verify_source(copied, original)

        verify_source(project, original)
        digest = hashlib.sha256(json.dumps(original, sort_keys=True).encode()).hexdigest()
        print(f"PASS: remote module pins changed stock normalization; {len(original)} Go source files unchanged ({digest}).")


try:
    main()
except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
    print(f"module-pin: {error}", file=sys.stderr)
    sys.exit(1)
PY
