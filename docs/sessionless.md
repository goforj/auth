# Serve an account through cookies and bearer credentials

The [example App](../examples/browser-authentication/main.go) has one account handler. Its only input from authentication is the verified numeric account ID.

```go
func showAccount(w http.ResponseWriter, accountID int64) {
    fmt.Fprintln(w, "Account", accountID)
}
```

For a browser request, `authweb.Protect` checks the session and account. The route takes the account ID from `auth.FromContext`. For an API client, the Project verifies a bearer credential and passes the resulting account ID to the same handler. Authorization still belongs to the Project.

## Select a credential

Wrap the example router with [the Project's bearer adapter](../examples/browser-authentication/bearer.go). Supply the same cookie configuration as the browser middleware.

```go
handler := withBearer(browser, cookies, verify)
```

The verifier receives the request context and the credential. It returns a positive account ID for an eligible account, zero for a rejected credential, or an error when it cannot check the credential. The Project owns key issuance, storage, expiry, rotation, revocation, and account eligibility.

| Request | Example policy |
| --- | --- |
| No Authorization header | Use the browser routes. |
| One valid bearer credential on GET /account | Pass its account ID to the handler. Set no cookies. |
| Multiple credentials, malformed header, expired or revoked key, or disabled account | Return 401. Never fall back to another credential. |
| Any Authorization header on refresh or logout | Return 401 before the browser service runs. |
| Verifier unavailable | Return 503 without the underlying error. |

Pass the verified account ID directly to the handler. A bearer request has no browser session. Keep synthetic session IDs in tests.

Run the [test with a real browser session and deterministic bearer fixtures](../examples/browser-authentication/bearer_test.go) from the auth checkout.

```sh
go -C examples test -race ./browser-authentication -run TestSessionlessAccount
```
