"""Measure the protected profile route with two App processes over one SQLite database."""

import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
from http.cookies import SimpleCookie
import json
from pathlib import Path
import os
import re
import secrets
import socket
import statistics
import subprocess
import tempfile
import time


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def serve(stack, project, binary, env, log):
    port = free_port()
    process = subprocess.Popen(
        [binary, "http:serve", "--host", "127.0.0.1", "--port", str(port)],
        cwd=project, env=dict(env, METRICS_PORT=str(free_port()), LIGHTHOUSE_ENABLED="false", LIGHTHOUSE_INSPECT_ENABLED="false"), stdout=log, stderr=log,
    )

    def stop():
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    stack.callback(stop)
    for _ in range(200):
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/-/health")
            response = conn.getresponse()
            response.read()
            if response.status == 200:
                stack.callback(conn.close)
                return conn
        except OSError:
            pass
        conn.close()
        if process.poll() is not None:
            raise RuntimeError("generated App exited during startup")
        time.sleep(0.05)
    raise RuntimeError("generated App health check timed out")


def measure(project, binary, mode, requests, cookie_names):
    with tempfile.TemporaryDirectory(prefix="auth-request-cost-") as tmp, ExitStack() as stack:
        root = Path(tmp)
        # The file driver will get ENOTDIR on cache IO in the unavailable case.
        unusable = root / "unavailable"
        unusable.touch()
        password = secrets.token_urlsafe(32)
        env = dict(os.environ, APP_ENV="local", DB_DRIVER="sqlite", DB_DSN="",
                   DB_SQLITE_DATABASE=str(root / "app.db"), DB_QUERY_LOGGING="true",
                   AUTH_BOOTSTRAP_USERNAME="request_cost", AUTH_BOOTSTRAP_EMAIL="cost@example.test",
                   AUTH_BOOTSTRAP_PASSWORD=password, API_JWT_SECRET_KEY=secrets.token_hex(32),
                   AUTH_COOKIE_SECURE="false", CACHE_DRIVER="memory", CACHE_SESSIONS_DRIVER=mode,
                   CACHE_SESSIONS_FILE_DIR=str(unusable / "cache"))
        subprocess.run([binary, "migrate"], env=env, cwd=project, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        logs = [stack.enter_context((root / f"app-{i}.log").open("w+b", buffering=0)) for i in range(2)]
        apps = [serve(stack, project, binary, env, log) for log in logs]
        apps[0].request("POST", "/api/v1/auth/login", json.dumps({"login": "request_cost", "password": password}),
                        {"Content-Type": "application/json"})
        login = apps[0].getresponse()
        login.read()
        if login.status != 200:
            raise RuntimeError(f"login returned {login.status}")
        cookies = SimpleCookie()
        for name, value in login.getheaders():
            if name.lower() == "set-cookie":
                cookies.load(value)
        def profile(app):
            header = "; ".join(f"{name}={cookies[name].value}" for name in cookie_names)
            app.request("GET", "/api/v1/auth/me", headers={"Cookie": header})
            response = app.getresponse()
            response.read()
            if response.status != 200:
                raise RuntimeError(f"profile returned {response.status}")
            for name, value in response.getheaders():
                if name.lower() == "set-cookie":
                    cookies.load(value)

        for app in apps:
            profile(app)
        starts = [os.fstat(log.fileno()).st_size for log in logs]
        durations = []
        for i in range(requests):
            start = time.perf_counter_ns()
            profile(apps[i % 2])
            durations.append((time.perf_counter_ns() - start) / 1_000_000)
        lines = []
        for log, start in zip(logs, starts):
            # A separate descriptor avoids repositioning the serving process's log.
            with open(log.name, "rb") as read:
                read.seek(start)
                lines.extend(re.sub(rb"\x1b\[[0-9;]*m", b"", line) for line in read)
        reads = sum(bool(re.search(rb"\bSELECT\b.*\b(?:users|auth_sessions)\b", line, re.I)) for line in lines)
        writes = sum(bool(re.search(rb"\b(?:INSERT INTO|UPDATE|DELETE FROM)\b.*\b(?:users|auth_sessions)\b", line, re.I)) for line in lines)
        return reads / requests, writes / requests, statistics.median(durations), sorted(durations)[(95 * requests - 1) // 100]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("legacy", type=Path)
    parser.add_argument("upgraded", type=Path)
    parser.add_argument("--requests", type=int, default=200)
    args = parser.parse_args()
    if args.requests < 2:
        parser.error("use at least two requests to exercise both instances")
    print(f"Two processes, {args.requests} successful warm requests per combination")
    print("version  cache        credentials  reads/req writes/req p50_ms p95_ms")
    for version, binary in (("legacy", args.legacy), ("upgraded", args.upgraded)):
        for driver, label in (("memory", "memory"), ("file", "unavailable")):
            for kind, names in (("access", ["auth_access"]), ("both", ["auth_access", "auth_refresh"])):
                reads, writes, median, tail = measure(args.project.resolve(), binary.resolve(), driver, args.requests, names)
                print(f"{version:8} {label:12} {kind:12} {reads:9.2f} {writes:10.2f} {median:6.2f} {tail:6.2f}")
                if version == "upgraded" and reads == 0:
                    raise RuntimeError("expected SQL logs for protected requests")


if __name__ == "__main__":
    main()
