"""Generate the auth README from runnable Go programs and measured unit coverage."""
import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path
from textwrap import dedent

root = Path(__file__).resolve().parents[1]
sections = (
    ("Password login", "browser-authentication", "login", "after-login", ("NewLocalAuthentication", "Authenticate")),
    ("Enrollment", "invited-member", "enroll", "end", ("CreateLocal",)),
    ("Browser authentication", "browser-authentication", "protected", "middleware", ("NewBrowserAuthentication", "FromContext")),
    ("HTTP middleware", "browser-authentication", "middleware", "end", ("Protect", "ProfileFromContext")),
    ("Session storage", "browser-session", "open", "rotate", ("Create", "Sign", "Authenticate")),
    ("Session lifecycle", "browser-session", "rotate", "end", ("Rotate", "Revoke")),
)


def render_page():
    page = (root / "docs/README.md.tmpl").read_text()
    rows = ["| Category | Functions |", "| ---: | :--- |"]
    for category, example, start, end, names in sections:
        source = (root / "examples" / example / "main.go").read_text()
        first, last = (f"// example:{mark}\n" for mark in (start, end))
        if source.count(first) != 1 or source.count(last) != 1:
            raise SystemExit(f"missing or duplicate snippet boundary for {start}")
        body = dedent(source.split(first, 1)[1].split(last, 1)[0].rstrip())
        slot = "{{" + start + "}}"
        title = "### " + " · ".join(names) + "\n"
        headings = re.findall(r"^#{1,6} .+$", page.partition(slot)[0], re.MULTILINE)
        if page.count(slot) != 1 or page.count(title) != 1 or headings[-1:] != [title.rstrip()]:
            raise SystemExit(f"README slot {start} must be inside {title.strip()}")
        anchors, links = [], []
        for name in names:
            if not re.search(r"\." + name + r"(?:\[[^\n]+?\])?\(", body):
                raise SystemExit(f"{example}/{start} does not call {name}")
            anchor = f"api-{start}-{name.lower()}"
            anchors.append(f'<a name="{anchor}"></a>')
            links.append(f"[{name}](#{anchor})")
        rows.append(f"| **{category}** | {' · '.join(links)} |")
        page = page.replace(title, "\n".join(anchors) + "\n\n" + title)
        page = page.replace(slot, "```go\n" + body + "\n```")
    page = page.replace("{{index}}", "\n".join(rows))
    if "{{" in page:
        raise SystemExit("README contains an unresolved slot")
    return page


def measure_units():
    packages = [".", "./authweb", "./oauth", "./session"]
    with tempfile.TemporaryDirectory() as tmp:
        profile = Path(tmp) / "units.cover"
        run = subprocess.run(
            ["go", "test", "-json", "-coverprofile", str(profile), *packages],
            cwd=root, capture_output=True, text=True,
        )
        if run.returncode:
            raise SystemExit(run.stdout + run.stderr)
        events = (json.loads(line) for line in run.stdout.splitlines())
        tests = sum(1 for e in events if e.get("Action") == "pass" and e.get("Test") and "/" not in e["Test"])
        covered = total = 0
        for line in profile.read_text().splitlines()[1:]:
            _, statements, hits = line.rsplit(" ", 2)
            total += int(statements)
            if int(hits):
                covered += int(statements)
    if not tests or not total:
        raise SystemExit("missing unit test or coverage results")
    # Truncate to avoid displaying full coverage if a small fraction is missing.
    tenths = covered * 1000 // total
    coverage = f"{tenths // 10}.{tenths % 10}%" if tenths % 10 else f"{tenths // 10}%"
    return str(tests), coverage


def badge(label, value, color):
    left, right = (len(word) * 7 + 12 for word in (label, value))
    width = left + right
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" role="img">
  <title>{label}: {value}</title>
  <clipPath id="r"><rect width="{width}" height="20" rx="3"/></clipPath>
  <g clip-path="url(#r)"><rect width="{width}" height="20" fill="#555"/><rect x="{left}" width="{right}" height="20" fill="{color}"/></g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,sans-serif" font-size="11">
    <text x="{left/2:g}" y="14">{label}</text><text x="{left + right/2:g}" y="14">{value}</text>
  </g>
</svg>
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    check = parser.parse_args().check
    files = {"README.md": render_page()}
    tests, coverage = measure_units()
    go_version = re.search(r"^go (\S+)$", (root / "go.mod").read_text(), re.MULTILINE)[1]
    for name, label, value, color in (
        ("license", "license", "MIT", "#0074ad"),
        ("go", "go", go_version + "+", "#0074ad"),
        ("status", "status", "private preview", "#555c68"),
        ("tests", "unit tests", tests, "#26723a"),
        ("coverage", "unit coverage", coverage, "#26723a"),
    ):
        files[f"docs/assets/badges/{name}.svg"] = badge(label, value, color)
    for relative, contents in files.items():
        path = root / relative
        if check:
            if not path.is_file() or path.read_text() != contents:
                raise SystemExit(f"{relative} is stale. Run make generate.")
        else:
            path.write_text(contents)


if __name__ == "__main__":
    main()
