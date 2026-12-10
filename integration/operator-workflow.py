"""Run an operator and a browser against the database provisioned by the generated test harness."""
from http.cookiejar import CookieJar
import os
from pathlib import Path
import secrets
import sys
import tempfile
import urllib.request

from project_http import port, request, run, serve


def main():
    project = Path(sys.argv[1])
    binary = project / "bin/app"
    metrics_port = str(port())
    env = dict(os.environ, APP_ENV="local", API_HTTP_PORT=str(port()), METRICS_PORT=metrics_port,
               METRICS_ENABLED="true", AUTH_COOKIE_SECURE="false", API_JWT_SECRET_KEY=secrets.token_hex(32),
               AUTH_REGISTER_REQUIRES_EMAIL_VERIFICATION="true", AUTH_EMAIL_VERIFICATION_RETURN_TOKEN="true",
               LIGHTHOUSE_ENABLED="false", LIGHTHOUSE_INSPECT_ENABLED="false")
    password = "Example1!" + secrets.token_hex(18)
    replacement = "Changed1!" + secrets.token_hex(18)
    jar = CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    run([binary, "auth:create-user", "--username", "operator", "--email", "operator@example.test",
         "--password", password], project, env)
    with tempfile.TemporaryDirectory() as directory, serve(binary, project, env, Path(directory) / "app.log") as base:
        auth = base + "/api/v1/auth"
        assert request(browser, auth + "/login", dict(login="operator", password=password))[0] == 200
        assert request(browser, auth + "/me")[1]["user"]["username"] == "operator"
        run([binary, "auth:set-password", "--login", "operator", "--password", replacement], project, env)
        assert request(browser, auth + "/me")[0] == 401
        assert request(browser, auth + "/login", dict(login="operator", password=password))[0] == 401
        assert request(browser, auth + "/login", dict(login="operator", password=replacement))[0] == 200
        jar.clear()
        status, signup = request(browser, auth + "/register", dict(display_name="Reader", email="reader@example.test", password=password))
        assert status == 200 and signup["requires_email_verification"] and not list(jar)
        assert request(browser, auth + "/email-verification/confirm", dict(token=signup["verification_token"]))[0] == 200
        assert request(browser, auth + "/login", dict(login="reader@example.test", password=password))[0] == 200
        assert request(browser, auth + "/me")[1]["user"]["email"] == "reader@example.test"
        with urllib.request.urlopen("http://127.0.0.1:" + metrics_port + "/metrics", timeout=5) as response:
            metrics = response.read().decode()
        assert any("auth_flows" in line and 'flow="login"' in line for line in metrics.splitlines()), "missing login metric"


if __name__ == "__main__":
    main()
