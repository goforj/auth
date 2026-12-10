"""Generate the auth README from runnable Go programs."""
import argparse
import re
from pathlib import Path
from textwrap import dedent

root = Path(__file__).resolve().parents[1]
sections = (
    ("HTTP", "browser-authentication", "protected", "middleware", ("NewBrowserAuthentication", "Protect", "ProfileFromContext")),
    ("Password login", "browser-authentication", "login", "http-login", ("NewLocalAuthentication", "Authenticate", "Sign")),
    ("Login response", "browser-authentication", "http-login", "protected", ("Login", "Write")),
    ("Logout", "browser-authentication", "middleware", "end", ("FromContext", "Revoke", "Clear")),
    ("Enrollment", "invited-member", "enroll", "end", ("CreateLocal",)),
    ("Recovery", "password-recovery", "reset", "end", ("NewGrants", "RequestPasswordReset", "ResetPassword")),
    ("Provider redirect", "provider-sign-in", "provider", "after-begin", ("Begin",)),
    ("Provider callback", "provider-sign-in", "callback", "end", ("Complete",)),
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
    output = (root / "examples/browser-authentication/output.txt").read_text().rstrip()
    page = page.replace("{{transcript}}", f"```text\n{output}\n```")
    if "{{" in page:
        raise SystemExit("README contains an unresolved slot")
    return page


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
    go_version = re.search(r"^go (\S+)$", (root / "go.mod").read_text(), re.MULTILINE)[1]
    for name, label, value, color in (
        ("license", "license", "MIT", "#0074ad"),
        ("go", "go", go_version + "+", "#0074ad"),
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
