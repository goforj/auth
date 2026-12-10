<p align="center"><img src="docs/assets/logo.png" width="280" alt="auth"></p>

# Auth

Give a Go application revocable browser sessions while keeping its own account model and migrations. The session store uses the application's GORM connection. A refresh token can rotate once, including when two App processes receive it at the same time.

[![Tests](https://github.com/goforj/auth/actions/workflows/test.yml/badge.svg)](https://github.com/goforj/auth/actions/workflows/test.yml)

## Quick start

With access to the private repository, run the SQLite example from the checkout.

```sh
go run ./examples/browser-session
```

The example starts after the application has authenticated account 42. It opens a temporary database and creates a signing key for the demonstration. In an application, use the configured database, an existing migration for `auth_sessions`, and a persistent signing key shared by the instances serving that session. [Complete example](examples/browser-session/main.go)

### Create and authenticate

```go
sessions := gormsession.New(func() (*gorm.DB, error) { return db, nil }, 30*time.Minute)
client := gormsession.Client{UserAgent: "Example browser"}
row, refresh, err := sessions.Create(ctx, 42, 24*time.Hour, client)
if err != nil {
	return err
}
access, err := signer.Sign(session.Access{AccountID: row.UserID, SessionID: row.ID, ExpiresAt: time.Now().Add(15 * time.Minute)})
if err != nil {
	return err
}
active, err := sessions.Authenticate(ctx, signer, access)
if err != nil {
	return err
}
fmt.Println("Signed in as account", active.UserID)
// Signed in as account 42
```

The browser receives the signed access token and the encoded refresh credential in secure, HTTP-only cookies. On a protected request, `Authenticate` verifies the signature and expiry, reads the current database record, and matches the session's owner. The App checks that the account is eligible and applies its own permissions.

### Rotate and revoke

```go
next, _, err := sessions.Rotate(ctx, refresh, 24*time.Hour, client)
if err != nil {
	return err
}
fmt.Println("Refresh credential changed:", next.Digest() != refresh.Digest())
// Refresh credential changed: true
if err := sessions.Revoke(ctx, active.UserID, active.ID); err != nil {
	return err
}
_, err = sessions.Authenticate(ctx, signer, access)
fmt.Println("Session revoked:", errors.Is(err, gormsession.ErrInactive))
// Session revoked: true
```

`Rotate` updates the stored digest only if the presented credential is still current and the session is active. Send the next cookie after the write succeeds. `Renew` extends an active session without rotating its secret. A failed conditional write returns `gormsession.ErrInactive`. An unavailable database returns an operational error. Revocation takes effect on the next authentication read across App instances sharing that database.

## Enroll a member with a custom schema

An invitation can determine a required organization ID. Pass a creation function that claims the invitation and inserts the member using the transaction supplied by `CreateLocal`. The Project owns both tables. A failed insert rolls back the invitation claim.

```go
id, err := enrollment.CreateLocal(ctx, credentials, func(ctx context.Context, tx *gorm.DB, account auth.NewAccount) (int64, error) {
	organizationID, err := claimInvitation(ctx, tx, proof, account.Email)
	if err != nil {
		return 0, err
	}
	row := member{Email: account.Email, PasswordHash: account.PasswordHash, OrganizationID: organizationID}
	err = tx.Create(&row).Error
	return row.ID, err
})
```

The stock `users` table uses `authgorm.CreateAccount` as the creation function. Run the custom example with `go run ./examples/invited-member`. [Complete invitation example](examples/invited-member/main.go)

## API index

| Category | Functions |
| --- | --- |
| Open and use a session | [New, Create, Sign, Authenticate, Active](#create-and-authenticate) |
| Enroll a local account | [NewEnrollment, CreateLocal, CreateAccount](#enroll-a-member-with-a-custom-schema) |
| Manage an existing session | [Rotate, Renew, Revoke](#rotate-and-revoke) |
| Read existing browser credentials | [NewAccessTokens, Verify, ParseRefreshToken, Matches](#credential-formats) |

### Credential formats

The `session` package supports GoForj's existing HS256 access tokens and opaque refresh cookies. `NewAccessTokens` takes the application's existing key. Generate at least 32 random bytes for a new deployment. `Verify` checks the signed credential. Use the store's `Authenticate` for the corresponding database session check.

`ParseRefreshToken` decodes the cookie, `SessionID` identifies its session, and `Matches` compares it with the stored SHA-256 digest. Keep the raw cookie out of logs and the database. [Credential example](session/example_test.go)

## Compatibility and development

This private module targets Go 1.21 or later. Session conformance tests exercise SQLite, MySQL, and PostgreSQL with separate connection pools. The generated-App browser check uses the existing schema and requires no session migration. Account lookup, password and verification flows, OAuth, and framework adoption remain under development. [Generated-App upgrade test](integration/README.md)

Run `make test`, `make test-integration`, and `make vet`. Regenerate this README with `make generate` after changing the example or its documentation template.
