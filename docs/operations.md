# Diagnose authentication failures

Start with the failing operation, HTTP status, and a request ID. Check the active App, database, migration history, and configuration. Keep credentials, request bodies, cookies, headers, callback URLs, raw provider errors, and recovery links out of logs, traces, and replay tools.

## Browser symptoms

| Symptom | What to check |
| --- | --- |
| Login succeeds but the next request returns 401 | Check the cookie names, host, path, HTTPS scheme, and expiry. A cookie scoped to `/staff` will not reach `/api`. Verify that the serving replica uses the same signing key and session store. |
| One replica repeatedly renews access | Compare the configured key versions and clock settings. Avoid printing key material. Check the browser session migration and idle policy. |
| Login returns 423 or 429 | A 423 indicates an account lock. A 429 indicates throttling. Check the normalized login and whether a proxy is collapsing many clients into one IP. [Organization boundaries](account-identifiers.md) |
| Profile or logout returns 500 | Check the account reader, database connection and signing configuration. A database failure must not be treated as an anonymous request. After a failed revocation, retain any renewal already returned and retry logout. |
| No recovery email arrives | Check the mailer's delivery outcome privately. An accepted public response can also mean the account is ineligible or the request was throttled. [Retry a failed delivery](../authgorm/migrations/README.md#retry-a-failed-delivery) |

## What a key change does

The default signer verifies one access signing key. Reject a missing key during startup with `session.NewAccessTokens`. Distribute a persistent random key to the replicas that intentionally share sessions. A process restart with the same key does not invalidate existing signatures.

Switching keys invalidates access signatures made by the old key. An eligible browser with a usable refresh credential can still recover its session and receive a new signature. Rotating the signing key alone does not revoke the stored session. To end access, revoke the relevant sessions through the store. If a rollout requires verification against multiple keys, supply your own `auth.AccessCredentials` and define a retirement time for each previous key.

## Who checks what

| Boundary | Responsibility |
| --- | --- |
| Deployment | Terminate TLS, restrict trusted proxies, and supply the same client address policy to login and refresh. Strip untrusted forwarded headers. Keep database and mail credentials out of recorded configuration. |
| App | Validate cookie configuration at startup. Apply origin and CSRF checks to cookie-authenticated state changes. Limit requests at the edge. Choose which routes accept browser or bearer credentials. Authorize every account operation. |
| App | Configure exact callback URLs and trusted issuers. Allow only intended return paths. Do not accept a provider's email alone as authority to link accounts. Keep provider diagnostics separate from public responses. |
| Library | Check credentials and account eligibility, apply login lockout and throttling, bind and claim OAuth state, verify provider responses, and guard session rotation and revocation. A custom provider must uphold its own provider-specific checks. |
| Generated App | Keep recovery response tokens disabled outside controlled development. Local mode can return tokens even when the explicit return-token flags are false. Review telemetry exclusions for any custom route paths and delivery implementations. |

For the special OAuth form POST callback, follow the [continuation handler](../authweb/oauth_form_post.go) and its state checks. Scope exceptions to the provider callback. Keep the rest of the App's CSRF controls in place.

## Defaults to review before deployment

- `LoginPolicy{}` allows five failed attempts before a 15-minute account lock. The normalized login and client IP pair has a separate ten-attempt, 15-minute limit. Default session lifetimes are 24 hours and 30 days with remember enabled.
- `auth.NewBrowser` requires an explicit refresh. Each successful refresh can renew an idle timeout up to the original login deadline. [Choose session limits](adapters.md#choose-session-limits).
- The existing GORM `BrowserPolicy{}` uses 15 minutes for access and 24 hours for renewal. Nonpositive idle durations disable idle expiry. Configure the same idle duration for login, the browser service, and session management. Apply the [browser migration](../authgorm/migrations/browser-sessions.md) before enabling browser metadata.
- `GrantOptions{}` uses one hour for resets and 24 hours for verification. Resend throttles are off unless configured. The standalone service defaults to hiding issued tokens.
- `OAuthOptions` requires App configuration. Nonpositive state and session durations select ten minutes and 24 hours respectively.
- `PasswordPolicy{}` sets no minimum length or character requirements. Choose a policy explicitly. Length checks count characters, while bcrypt limits input to 72 bytes.

Use `time.Duration` units such as `15*time.Minute`. Pass the request context to the operation. Keep the database accessor, account factories, signer, and delivery implementation explicit. Constructors do not migrate the database or test external services. Check availability separately.

## Registration and partial failures

Enrollment commits the account before verification mail or automatic login. If the first sign-in fails, correct the identifier mapping, sign in to the saved account, or request verification as appropriate. Repeating enrollment can conflict with the existing email.

The standalone `AuthenticateBrowser` path runs the optional profile query and signs access before commit. Use the transaction supplied to that query. Return an error to abort. Wait for success before sending external notifications, updating caches, or writing cookies.

For provider sign-in, `CompleteBrowser` commits provider metadata, account activity and session creation only after the optional profile read and access signing succeed. The state claim remains consumed. Restart at `Begin` after a failed exchange. Linking returns an empty token pair and keeps the original browser session. The lower-level `Complete` method commits before caller-managed issuance. A subsequent signing failure can leave an active session.

An external notification failure after commit does not roll back the login. Retry only the notification. Use a Project-owned outbox record inside the transaction if delivery must survive a process crash. Send it from a separate worker with an idempotency key.
