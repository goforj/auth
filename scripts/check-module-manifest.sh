#!/bin/sh
# Check ownership and coordinated versions without downloading unreleased tags.
set -eu
cd "$(dirname "$0")/.."
export GOWORK=off
python3 - "${1:-}" <<'PY'
import json
from pathlib import Path
import subprocess
import sys

root = "github.com/goforj/auth"
expected = sys.argv[1]
modules = {}
for line in Path("scripts/module-manifest.txt").read_text().splitlines():
    fields = line.partition("#")[0].split()
    if not fields:
        continue
    if len(fields) != 2 or fields[0] not in ("published", "tooling"):
        sys.exit(f"Invalid module entry: {line}")
    kind, directory = fields
    if directory in modules:
        sys.exit(f"Duplicate module: {directory}")
    modules[directory] = kind

actual = {str(p.parent) for p in Path(".").rglob("go.mod")
          if not {".git", "vendor", "node_modules"}.intersection(p.parts) and p.parts[0] != "framework"}
if actual != modules.keys():
    sys.exit(f"Module inventory mismatch: {sorted(actual.symmetric_difference(modules))}")

published = {root if d == "." else root + "/" + d: d for d, kind in modules.items() if kind == "published"}
for name, directory in published.items():
    mod = json.loads(subprocess.check_output(["go", "-C", directory, "mod", "edit", "-json"]))
    if mod["Module"]["Path"] != name:
        sys.exit(f"{directory}/go.mod must declare {name}")
    if mod.get("Replace"):
        sys.exit(f"{directory}/go.mod contains a replacement. Use scripts/local-modfile.sh for local builds.")
    for dep in mod.get("Require") or []:
        path, version = dep["Path"], dep["Version"]
        if path != root and not path.startswith(root + "/"):
            continue
        if path not in published:
            sys.exit(f"{name} depends on unpublished module {path}")
        expected = expected or version
        if version != expected or version in ("v0.0.0", "v0.0.0-00010101000000-000000000000"):
            sys.exit(f"{name} requires {path} at {version}, expected a coordinated revision ({expected})")
print(f"Checked {len(published)} published modules and {len(modules)-len(published)} tooling modules")
PY
