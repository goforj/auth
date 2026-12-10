"""Verify module replacement, owner files, migrations, and branded delivery in an adopted Project."""
import argparse
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import tempfile


def run(args, cwd, env):
    result = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE, text=True)
    if result.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} exited with status {result.returncode}")
    return result.stdout


def edit_once(path, before, after):
    source = path.read_text()
    if source.count(before) != 1:
        raise RuntimeError(f"expected one customization point in {path.name}")
    path.write_text(source.replace(before, after))


migration = """package migrations

import "github.com/goforj/goforj/schema"

// init registers the Project's organization column in its existing stream.
func init() { Migrations.Add(AddOrganization{}) }

// AddOrganization records the tenant that provisioned the account.
type AddOrganization struct{}

// Up backfills existing stock users with the default organization.
func (AddOrganization) Up(s *schema.Editor) {
    s.AddColumn("users", schema.BigInteger("organization_id").Default(7))
}

// Down removes the Project-owned extension.
func (AddOrganization) Down(s *schema.Editor) {
    s.DropColumn("users", "organization_id")
}
"""

presentation_test = """package auth

import "testing"

// TestProjectDeliveryBrand verifies the Project's reset message after dependency updates.
func TestProjectDeliveryBrand(t *testing.T) {
    subject, _, _ := PasswordResetMessage(PasswordResetDelivery{User: &User{Username: "lee"}})
    if subject != "Orbit password recovery" {
        t.Fatalf("reset subject = %q", subject)
    }
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("renderer", type=Path)
    args = parser.parse_args()
    module = Path(__file__).resolve().parents[1]
    renderer = args.renderer.resolve()
    with tempfile.TemporaryDirectory(prefix="goforj-auth-custom-", dir="/tmp") as tmp:
        root = Path(tmp)
        project = root / "project"
        shutil.copytree(args.project, project, ignore=shutil.ignore_patterns(".git", "bin", "node_modules", "_data"))
        fork = project / "third_party/local-auth"
        fork.mkdir(parents=True)
        archive = root / "auth.tar"
        subprocess.run(["git", "archive", "--format=tar", "-o", archive, "HEAD"], cwd=module, check=True)
        subprocess.run(["tar", "-xf", archive, "-C", fork], check=True)
        env = dict(os.environ, GOWORK="off", APP_ENV="local", DB_DRIVER="sqlite", DB_DSN="",
                   DB_SQLITE_DATABASE=str(root / "project.db"), AUTH_BOOTSTRAP_USERNAME="",
                   AUTH_BOOTSTRAP_PASSWORD="", API_JWT_SECRET_KEY=secrets.token_hex(32))
        user = project / "internal/auth/user.go"
        delivery = project / "internal/auth/delivery.go"
        edit_once(user, "type User struct {", 'type User struct {\n\tOrganizationID int64 `gorm:"column:organization_id;default:7" json:"-"`')
        edit_once(delivery, 'return "Reset your password",', 'return "Orbit password recovery",')
        forward = project / "migrations/app/default/2026_12_11_000001_add_organization.go"
        forward.write_text(migration)
        test = project / "internal/auth/project_delivery_test.go"
        test.write_text(presentation_test)
        subprocess.run(["gofmt", "-w", user, delivery, forward, test], check=True)
        run(["go", "mod", "edit", "-replace=github.com/goforj/auth=./third_party/local-auth"], project, env)
        owned = [user, delivery, test, *forward.parent.glob("[0-9]*.go")]
        hashes = {file: hashlib.sha256(file.read_bytes()).digest() for file in owned}
        for _ in range(2):
            run([renderer, "render"], project, env)
            if any(hashlib.sha256(file.read_bytes()).digest() != digest for file, digest in hashes.items()):
                raise RuntimeError("render rewrote Project-owned auth source or migration history")
            selected = run(["go", "list", "-m", "-f", "{{.Dir}}", "github.com/goforj/auth"], project, env)
            if Path(selected.strip()).resolve() != fork.resolve():
                raise RuntimeError("render lost the Project's module replacement")
        run(["go", "test", "-count=1", "-run", "^TestProjectDeliveryBrand$", "./internal/auth"], project, env)
        run([renderer, "build"], project, env)
        binary = project / "bin/app"
        run([binary, "migrate"], project, env)
        run([binary, "auth:create-user", "--username", "lee", "--email", "lee@example.test",
             "--password", "Test-1!" + secrets.token_urlsafe(32)], project, env)
        with sqlite3.connect(env["DB_SQLITE_DATABASE"]) as db:
            if db.execute("SELECT organization_id FROM users WHERE username = 'lee'").fetchone() != (7,):
                raise RuntimeError("the enrolled member lost its Project-owned organization")
        print("Passed two renders, local auth replacement, branded reset, preserved SQL history, and organization enrollment.")


if __name__ == "__main__":
    main()
