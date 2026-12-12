# Account IDs and organization logins

The session, credential, and principal APIs use a positive `int64` account ID. Keep a unique public UUID in your Project's account table and resolve it through the Project repository. If an existing table uses only UUIDs, add a stable numeric mapping with a unique constraint in both directions. Store the numeric key in auth records. Preserve that mapping through restores and imports. Native UUID-only auth keys are unsupported.

The [organization login test](../examples/login-audit/organization_test.go) creates two accounts with the same handle and different public UUIDs. Both callers use the same database and IP address.

## Qualify the name before authentication

The default login throttle uses the normalized login and IP address in a shared `login` scope. If you restrict only the account query by organization, two people called Alice can still block each other. A successful sign-in can also clear the other person's failure counter.

In the example the App resolves the organization from trusted routing data. It accepts only short handles without separators and stores a unique qualified username such as `42/alice`. Apply the same normalization when enrolling and signing in.

```go
identifier, err := organizationLogin(organizationID, handle)
if err != nil {
    return auth.LoginResult{}, err
}
return login.Authenticate(ctx, auth.LoginInput{
    Login: identifier, Password: password, IPAddress: clientIP,
})
```

The Project's `ByLogin` matches only the qualified username. It delegates failure counters and successful account updates to the stock binding. The Project decides how to display the unqualified handle. For an existing schema, preserve the full identifier for throttling and map it to your organization and handle columns inside the adapter.

Recovery lookup, OAuth linking, signup, and session eligibility also need an unambiguous account boundary. The example covers password login. Each organization account gets its own numeric ID. When organizations share one account ID, account-wide lockout and session revocation apply to that same account. Use separate auth stores if you require fully isolated account lifecycles.

Run the check from the auth checkout.

```sh
go -C examples test -race ./login-audit -run TestOrganizationLogin
```
