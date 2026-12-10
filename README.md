# Auth

Go session credentials for applications that own their account model and database. The first package, `github.com/goforj/auth/session`, reads and issues the access and refresh credentials used by generated GoForj Apps.

The package signs HS256 access tokens and checks their signature, expiry, session ID, and account subject. For refresh credentials, it generates an opaque secret, encodes the cookie, and compares the presented secret with the SHA-256 digest stored in the session row. Only the digest belongs in the database. The raw credential belongs in the browser's secure, HTTP-only cookie.

## Using session credentials

Construct `session.NewAccessTokens(signingKey)` with the App's existing signing key. For a new deployment, generate a high-entropy key of at least 32 random bytes and keep it in the App's secret store. Changing the key invalidates existing access tokens.

Use `Sign` when issuing an access token and `Verify` when reading one. After verification, the App must load the named session, match its account ID, check expiry and revocation, and confirm the account is eligible. The returned claims alone do not authorize a request.

For a new session, call `NewSessionID` and `NewRefreshToken`. Persist the token's `Digest()` with the session and send `Encode()` to the browser after the write succeeds. On refresh, call `ParseRefreshToken`, load the session by `SessionID()`, and call `Matches` with its stored digest. The caller owns the database operation that replaces the old digest with the next one.

## Development

Run `go test -race ./...` and `go vet ./...` from the module root. The compatibility tests use the original cookie encoding and claim names. The browser test signs in on a generated SQLite App and switches binaries while keeping the browser open. [Browser upgrade test](integration/README.md)

This is an initial private implementation. Session persistence, account lookup, reset and verification flows, and OAuth still run in the generated App. The Go API is provisional.
