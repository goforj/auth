"""Exercise compiled generated Apps over loopback HTTP."""
from contextlib import contextmanager
import json
import socket
import subprocess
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
                    raise RuntimeError("generated App startup timed out\n" + log.read_text())
                time.sleep(0.1)
            yield base
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
