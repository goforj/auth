"""Run the native adapter against disposable SQL servers with the existing transaction fixtures."""

import os
import secrets
import subprocess
import time
from pathlib import Path


tools = Path(__file__).resolve().parents[1]


def check(driver, image, user, dbport):
    print(f"Testing {image}", flush=True)
    password = secrets.token_hex(20)
    settings = (
        {"POSTGRES_DB": "trial", "POSTGRES_PASSWORD": password}
        if driver == "postgres"
        else {
            "MYSQL_DATABASE": "trial",
            "MYSQL_USER": user,
            "MYSQL_PASSWORD": password,
            "MYSQL_ROOT_PASSWORD": secrets.token_hex(20),
        }
    )
    args = ["docker", "run", "--rm", "-d", "-p", f"127.0.0.1::{dbport}"]
    for key in settings:
        args.extend(["-e", key])
    container = subprocess.check_output(
        [*args, image], text=True, env={**os.environ, **settings}
    ).strip()
    try:
        exposed = (
            subprocess.check_output(
                ["docker", "port", container, str(dbport)], text=True
            )
            .strip()
            .split(":")[-1]
        )
        probe = (
            ["pg_isready", "-h", "127.0.0.1", "-U", user]
            if driver == "postgres"
            else ["mysqladmin", "ping", "-h", "127.0.0.1", "--silent"]
        )
        for _ in range(90):
            if (
                subprocess.run(
                    ["docker", "exec", container, *probe],
                    check=False,
                    capture_output=True,
                ).returncode
                == 0
            ):
                break
            time.sleep(1)
        else:
            raise RuntimeError(f"{driver} never became ready")
        if driver == "mysql":
            dsn = f"{user}:{password}@tcp(127.0.0.1:{exposed})/trial?parseTime=true&loc=UTC"
            command = ["mysql", "-u", user, "trial"]
            options = ["-e", "MYSQL_PWD"]
        else:
            dsn = f"host=127.0.0.1 port={exposed} user={user} password={password} dbname=trial sslmode=disable"
            command = ["psql", "-v", "ON_ERROR_STOP=1", "-U", user, "trial"]
            options = []
        pattern = f"*.{driver}.sql"
        base = sorted((tools / "sqlsessions/testdata/transactions").glob(pattern))
        forward = sorted((tools.parent / "authgorm/migrations").glob(pattern))
        for path in base + forward:
            with path.open() as migration:
                subprocess.run(
                    ["docker", "exec", "-i", *options, container, *command],
                    stdin=migration,
                    check=True,
                    env={**os.environ, "MYSQL_PWD": password},
                )
        # Apply the no-default column while the server database is empty.
        for selector in ("-run=^TestCustomProject$", "-skip=^TestCustomProject$"):
            subprocess.run(
                ["go", "test", "-race", "-count=1", "-v", selector, "./..."],
                cwd=tools / "nativeorm",
                check=True,
                env={**os.environ, "TRIAL_DIALECT": driver, "TRIAL_DSN": dsn},
            )
    finally:
        subprocess.run(
            ["docker", "rm", "-f", container], check=True, stdout=subprocess.DEVNULL
        )


check("mysql", "mysql:8.4", "trial", 3306)
check("postgres", "postgres:16", "postgres", 5432)
