"""Render the README from the checked-in example and its documentation template."""
import argparse
from pathlib import Path
from textwrap import dedent

root = Path(__file__).resolve().parents[1]
page = (root / "docs/README.md.tmpl").read_text()
for example, section, end in (
    ("browser-session", "open", "rotate"),
    ("browser-authentication", "protected", "middleware"),
    ("browser-authentication", "middleware", "end"),
    ("browser-session", "rotate", "end"),
    ("invited-member", "enroll", "end"),
):
    source = (root / "examples" / example / "main.go").read_text()
    start_marker = "// example:" + section + "\n"
    end_marker = "// example:" + end + "\n"
    if source.count(start_marker) != 1 or source.count(end_marker) != 1:
        raise SystemExit(f"missing or duplicate example boundary for {section}")
    body = source.split(start_marker, 1)[1].split(end_marker, 1)[0].rstrip()
    snippet = "```go\n" + dedent(body) + "\n```"
    marker = "{{" + section + "}}"
    if page.count(marker) != 1:
        raise SystemExit(f"missing or duplicate README slot for {section}")
    page = page.replace(marker, snippet)

parser = argparse.ArgumentParser()
parser.add_argument("--check", action="store_true")
path = root / "README.md"
if parser.parse_args().check:
    if path.read_text() != page:
        raise SystemExit("README.md is stale. Run make generate.")
else:
    path.write_text(page)
