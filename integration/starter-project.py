"""Build the largest generated composition and sign in on its three App frontends."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def run(args, cwd, env):
    subprocess.run(args, cwd=cwd, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("framework", type=Path)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    framework = args.framework.resolve()
    library = Path(__file__).resolve().parents[1]
    env = dict(os.environ, GOWORK="off", NO_COLOR="1", LIGHTHOUSE_ENABLED="false",
               LIGHTHOUSE_INSPECT_ENABLED="false")
    trial = Path(tempfile.mkdtemp(prefix="goforj-auth-starters-", dir="/tmp"))
    try:
        project = trial / "project"
        project.mkdir()
        renderer = trial / "forj"
        run(["go", "build", "-o", renderer, "./cmd/forj"], framework, env)
        auth = ["cli", "web_api", "web_ui", "database_sqlite", "auth", "mail", "cache", "metrics"]
        full = auth + ["oauth", "demo_app", "docker", "jobs", "scheduler", "storage", "search",
                       "feature", "notification", "events", "observability", "grafana"]
        config = {
            "project_name": "StarterAuthentication", "module_name": "example.com/starterauthentication",
            "render": {"auth_module": True, "components": full, "starter_kit": "vue",
                       "agent_guidance": "none", "module_replaces": {"github.com/goforj/goforj": str(framework)}},
            "apps": {"customer": {"components": auth, "starter_kit": "react", "auth_schema_owner": "app"},
                     "staff": {"components": auth, "starter_kit": "templ_htmx", "auth_schema_owner": "staff"}},
        }
        (project / ".goforj.yml").write_text(json.dumps(config))
        run([renderer, "render"], project, env)
        selected = json.loads(subprocess.check_output(["go", "list", "-m", "-json", "github.com/goforj/auth"], cwd=project, env=env))
        if selected.get("Replace"):
            raise RuntimeError("the starter Project must build against the required private module")
        for app in ["app", "customer", "staff"]:
            frontend = project / "cmd" / app / "frontend"
            run(["npm", "ci", "--no-audit", "--no-fund"], frontend, env)
            run(["npm", "run", "build"], frontend, env)
            prefix = [] if app == "app" else [app]
            run([renderer, *prefix, "build"], project, env)
        run(["go", "test", "-count=1", "./internal/starterui", "./app/..."], project, env)
        run(["go", "test", "-count=1", "-run", "^TestSensitiveAuth", "./internal/http"], project, env)
        run(["node", library / "integration/starter-login.cjs", project], project, env)
        print("Passed full Project build and signed in through Vue, React and server-rendered Apps.")
    finally:
        if args.keep:
            print(f"Project retained in {trial}")
        else:
            shutil.rmtree(trial)


if __name__ == "__main__":
    main()
