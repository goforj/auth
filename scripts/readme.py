"""Generate the auth README from runnable Go programs."""
import argparse
import re
from pathlib import Path
from textwrap import dedent

root = Path(__file__).resolve().parents[1]
# Each row identifies the runnable source and the API calls demonstrated in its marked excerpt.
sections = (
    ("GoForj web", "goforj-web", "web-login", ("NewBrowser", "LoginWithCookies")),
    ("Handler tests", "acting-as", "acting-as", ("ActingAs",)),
    ("Account adapters", "login-audit", "audit", ("LocalAccounts.CompleteLogin",)),
    ("Account adapters", "login-audit", "profile-login", ("AuthenticateBrowser",)),
    ("Enrollment", "invited-member", "enroll", ("NewEnrollment", "CreateLocal")),
    ("Password login", "password-recovery", "login", ("NewLocalAuthentication", "Authenticate")),
    ("net/http routes", "browser-authentication", "http-routes", ("Protect", "LoginHandler", "RefreshHandler", "LogoutHandler")),
    ("Protected requests", "browser-authentication", "protected", ("ProfileFromContext",)),
    ("Protected requests", "browser-authentication", "browser-service", ("NewBrowserAuthentication",)),
    ("Protected requests", "provider-sign-in", "browser-account", ("Authenticate", "PublicProfile")),
    ("Recovery", "password-recovery", "request-reset", ("NewGrants", "RequestPasswordReset")),
    ("Recovery", "password-recovery", "reset", ("ResetPassword",)),
    ("Email verification", "email-verification", "verify-email", ("RequestEmailVerification", "VerifyEmail")),
    ("Provider accounts", "provider-sign-in", "oauth", ("NewOAuth",)),
    ("Provider accounts", "provider-sign-in", "begin-link", ("Begin",)),
    ("Provider accounts", "provider-sign-in", "provider-browser", ("CompleteBrowser",)),
    ("Provider accounts", "provider-sign-in", "write-binding", ("WriteOAuthBinding",)),
    ("Provider accounts", "provider-sign-in", "take-binding", ("TakeOAuthBinding",)),
    ("Provider accounts", "provider-sign-in", "complete-link", ("Complete",)),
    ("Provider accounts", "provider-sign-in", "connections", ("Identities",)),
    ("Provider accounts", "provider-sign-in", "unlink", ("Unlink",)),
    ("Access credentials", "browser-session", "signer", ("NewAccessTokens",)),
    ("Session storage", "browser-session", "create-session", ("gormsession.New", "Create")),
    ("Access credentials", "browser-session", "access", ("Sign", "Store.Authenticate")),
    ("Session storage", "browser-session", "rotate", ("Rotate", "Revoke")),
    ("Built-in OAuth clients", "provider-clients", "github", ("NewGitHub",)),
    ("Built-in OAuth clients", "provider-clients", "google", ("NewGoogle",)),
    ("Built-in OAuth clients", "provider-clients", "microsoft", ("NewMicrosoft",)),
    ("Built-in OAuth clients", "provider-clients", "apple", ("NewApple",)),
    ("Built-in OAuth clients", "provider-clients", "gitlab", ("NewGitLab",)),
    ("Built-in OAuth clients", "provider-clients", "discord", ("NewDiscord",)),
    ("Built-in OAuth clients", "provider-clients", "linkedin", ("NewLinkedIn",)),
    ("Built-in OAuth clients", "provider-clients", "facebook", ("NewFacebook",)),
    ("OpenID Connect", "slack-oidc", "slack-oidc", ("NewOIDC",)),
)


def excerpt(path, start):
    source = path.read_text()
    first, last = (f"// example:{mark}\n" for mark in (start, "end-" + start))
    if source.count(first) != 1 or source.count(last) != 1:
        raise SystemExit(f"missing or duplicate snippet boundary for {start}")
    body, boundary, _ = source.split(first, 1)[1].partition(last)
    if not boundary:
        raise SystemExit(f"example boundaries are reversed for {start}")
    return dedent(body.rstrip())


def render_page():
    page = (root / "docs/README.md.tmpl").read_text()
    programs = {path.parent.name for path in (root / "examples").glob("*/main.go")}
    catalog = page.partition("## Runnable examples\n")[2].partition("\n## ")[0]
    links = set(re.findall(r"\]\(examples/([\w-]+)/main\.go\)", catalog))
    if programs != links or programs != {example for _, example, _, _ in sections}:
        raise SystemExit("Each runnable example needs a source link and an indexed excerpt")
    groups = {}
    for category, example, start, names in sections:
        source = {"audit": "audit.go", "write-binding": "provider.go", "take-binding": "provider.go"}.get(start, "main.go")
        body = excerpt(root / "examples" / example / source, start)
        slot = "{{" + start + "}}"
        title = "### " + " · ".join(names) + "\n"
        headings = re.findall(r"^#{1,6} .+$", page.partition(slot)[0], re.MULTILINE)
        if page.count(slot) != 1 or page.count(title) != 1 or headings[-1:] != [title.rstrip()]:
            raise SystemExit(f"README slot {start} must be inside {title.strip()}")
        anchors, links = [], []
        for name in names:
            method = re.escape(name.split(".")[-1])
            if not re.search(r"\." + method + r"(?:\[[^\n]+?\])?\(", body):
                raise SystemExit(f"{example}/{start} does not call {name}")
            anchor = f"api-{start}-{name.lower().replace('.', '-')}"
            anchors.append(f'<a name="{anchor}"></a>')
            links.append(f"[{name}](#{anchor})")
        groups.setdefault(category, []).extend(links)
        page = page.replace(title, "".join(anchors) + "\n\n" + title)
        page = page.replace(slot, "```go\n" + body + "\n```")
    rows = ["| Category | Functions |", "| ---: | :--- |"]
    rows.extend(f"| **{category}** | {' · '.join(links)} |" for category, links in groups.items())
    page = page.replace("{{index}}", "\n".join(rows))
    audit = excerpt(root / "examples/login-audit/main.go", "audit-binding")
    page = page.replace("{{audit-binding}}", f"```go\n{audit}\n```")
    bindings = excerpt(root / "integration/testdata/custommembers/app/auth.go", "member-bindings")
    page = page.replace("{{member-bindings}}", f"```go\n{bindings}\n```")
    output = (root / "examples/goforj-web/output.txt").read_text().rstrip()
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
    files = {
        "README.md": render_page(),
        "examples/provider-sign-in/setup.go": "// Code generated from examples/goforj-web/setup.go by make generate. DO NOT EDIT.\n"
        + (root / "examples/goforj-web/setup.go").read_text(),
        "examples/provider-sign-in/accounts.sql": "-- Generated from examples/internal/demo by make generate.\n"
        + (root / "examples/internal/demo/accounts.sql").read_text()
        + (root / "examples/internal/demo/oauth.sql").read_text(),
        "examples/goforj-web/accounts.sql": "-- Generated from examples/internal/demo/accounts.sql by make generate.\n"
        + (root / "examples/internal/demo/accounts.sql").read_text()
        + (root / "authgorm/migrations/000005_session_lifetime.sqlite.sql").read_text(),
    }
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
