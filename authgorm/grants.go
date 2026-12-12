package authgorm

import (
	"context"
	"sync"

	"github.com/goforj/auth"
	"gorm.io/gorm"
)

// GrantOptions sets recovery lifetimes, optional resend throttles, and explicit development token exposure.
// Zero lifetimes select one hour for resets and 24 hours for verification; zero intervals disable throttling.
type GrantOptions = auth.GrantOptions

// Grants owns atomic recovery transitions on a Project-owned database and account binding.
type Grants struct {
	open      func() (*gorm.DB, error)
	bind      func(*gorm.DB) GrantAccounts
	passwords auth.PasswordPolicy
	delivery  auth.GrantDelivery
	options   GrantOptions
}

// NewGrants binds recovery collaborators without opening the database or running migrations.
func NewGrants(open func() (*gorm.DB, error), bind func(*gorm.DB) GrantAccounts, passwords auth.PasswordPolicy, delivery auth.GrantDelivery, options GrantOptions) *Grants {
	return &Grants{open: open, bind: bind, passwords: passwords, delivery: delivery, options: options}
}

// service resolves the lazy connection once per operation, after input validation.
func (g *Grants) service() *auth.Grants {
	store := GrantStore{open: sync.OnceValues(g.open), bind: g.bind}
	return auth.NewGrants(store, g.passwords, g.delivery, g.options)
}

// RequestPasswordReset accepts missing, inactive, throttled, delivered, and delivery-failed requests uniformly.
// Infrastructure failures remain errors for private reporting; delivery failures are private result metadata.
func (grants *Grants) RequestPasswordReset(ctx context.Context, login string, client auth.GrantClient) (auth.GrantRequestResult, error) {
	return grants.service().RequestPasswordReset(ctx, login, client)
}

// RequestEmailVerification issues an address-bound grant for a trusted, committed account ID.
func (grants *Grants) RequestEmailVerification(ctx context.Context, accountID int64, client auth.GrantClient) (auth.GrantRequestResult, error) {
	return grants.service().RequestEmailVerification(ctx, accountID, client)
}

// ResetPassword claims one current grant, replaces the credential, and revokes all sessions atomically.
func (grants *Grants) ResetPassword(ctx context.Context, encoded, password string) error {
	return grants.service().ResetPassword(ctx, encoded, password)
}

// ReplacePassword is the trusted operator reset path and revokes every existing session and reset grant.
func (grants *Grants) ReplacePassword(ctx context.Context, accountID int64, password string) error {
	return grants.service().ReplacePassword(ctx, accountID, password)
}

// ChangePassword verifies the current credential and preserves only the caller's owned active session.
func (grants *Grants) ChangePassword(ctx context.Context, accountID int64, sessionID, currentPassword, password string) error {
	return grants.service().ChangePassword(ctx, accountID, sessionID, currentPassword, password)
}

// VerifyEmail claims a grant only while its captured address remains the account's current address.
func (grants *Grants) VerifyEmail(ctx context.Context, encoded string) error {
	return grants.service().VerifyEmail(ctx, encoded)
}

// ChangeEmail clears verification and invalidates previous-address grants in the same transaction.
func (grants *Grants) ChangeEmail(ctx context.Context, accountID int64, email string) error {
	return grants.service().ChangeEmail(ctx, accountID, email)
}

// ChangeEmailTx lets Project profile writes participate in the recovery-address transaction.
// The caller must use tx for its related domain writes and commit only after this method succeeds.
func (grants *Grants) ChangeEmailTx(ctx context.Context, tx *gorm.DB, accountID int64, email string) error {
	return grants.service().ChangeEmailTx(ctx, New(tx).Grants().WithAccounts(grants.bind).BindTx(ctx, tx), accountID, email)
}
