package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// GrantOptions sets recovery lifetimes, optional resend throttles, and explicit development token exposure.
// Zero lifetimes select one hour for resets and 24 hours for verification; zero intervals disable throttling.
type GrantOptions struct {
	ResetTTL                   time.Duration
	VerificationTTL            time.Duration
	ResetResendInterval        time.Duration
	VerificationResendInterval time.Duration
	ExposeTokens               bool
}

// Grants owns atomic recovery transitions on a Project-owned database and account binding.
type Grants struct {
	store     GrantStore
	codec     RecoveryPasswords
	passwords PasswordPolicy
	delivery  GrantDelivery
	options   GrantOptions
}

// NewGrants binds recovery collaborators without opening the database or running migrations.
func NewGrants(store GrantStore, passwords PasswordPolicy, delivery GrantDelivery, options GrantOptions) *Grants {
	if options.ResetTTL <= 0 {
		options.ResetTTL = time.Hour
	}
	if options.VerificationTTL <= 0 {
		options.VerificationTTL = 24 * time.Hour
	}
	return &Grants{store: store, codec: Bcrypt{}, passwords: passwords, delivery: delivery, options: options}
}

// RecoveryPasswords requires explicit recognition of local hashes before issuing reset links.
type RecoveryPasswords interface {
	Passwords
	HasLocalPassword(hash string) bool
}

// HasLocalPassword excludes provider-only placeholders and unrecognized encodings.
func (Bcrypt) HasLocalPassword(hash string) bool {
	_, err := bcrypt.Cost([]byte(hash))
	return err == nil && hash != placeholder
}

// WithPasswords returns a copy using the Project codec for both verification and replacement.
func (grants Grants) WithPasswords(codec RecoveryPasswords) *Grants {
	grants.codec = codec
	return &grants
}

// hash validates the new password before acquiring the account lock.
func (grants *Grants) hash(password string) (string, error) {
	if err := grants.passwords.Validate(password); err != nil {
		return "", err
	}
	return grants.codec.Hash(password)
}

// RequestPasswordReset accepts missing, inactive, throttled, delivered, and delivery-failed requests uniformly.
// Infrastructure failures remain errors for private reporting; delivery failures are private result metadata.
func (grants *Grants) RequestPasswordReset(ctx context.Context, login string, client GrantClient) (GrantRequestResult, error) {
	login = strings.ToLower(strings.TrimSpace(login))
	if login == "" {
		return GrantRequestResult{}, nil
	}
	account, err := grants.store.ByLogin(ctx, login)
	if grantAccountMissing(err) {
		return GrantRequestResult{}, nil
	}
	if err != nil {
		return GrantRequestResult{}, err
	}
	return grants.issue(ctx, account.ID, PasswordReset, client)
}

// RequestEmailVerification issues an address-bound grant for a trusted, committed account ID.
func (grants *Grants) RequestEmailVerification(ctx context.Context, accountID int64, client GrantClient) (GrantRequestResult, error) {
	return grants.issue(ctx, accountID, EmailVerification, client)
}

// issue serializes resends with account changes and commits before invoking the external delivery dependency.
func (grants *Grants) issue(ctx context.Context, accountID int64, kind GrantKind, client GrantClient) (GrantRequestResult, error) {
	reset := kind == PasswordReset
	var resetDelivery PasswordResetDelivery
	var verificationDelivery EmailVerificationDelivery
	issued := false
	err := grants.store.WithinGrants(ctx, func(tx GrantTx) error {
		account, err := lockGrantAccount(ctx, tx, accountID)
		if grantAccountMissing(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !account.Active || account.Email == "" || (reset && !grants.codec.HasLocalPassword(account.PasswordHash)) || (!reset && account.EmailVerifiedAt != nil) {
			return nil
		}
		now := time.Now().UTC()
		interval, ttl := grants.options.VerificationResendInterval, grants.options.VerificationTTL
		if reset {
			interval, ttl = grants.options.ResetResendInterval, grants.options.ResetTTL
		}
		if interval > 0 {
			recent, err := tx.RecentGrant(kind, accountID, now.Add(-interval), now)
			if err != nil {
				return err
			}
			if recent {
				return nil
			}
		}
		if err := tx.InvalidateGrants(kind, accountID, now); err != nil {
			return err
		}
		client.UserAgent, client.IPAddress = strings.TrimSpace(client.UserAgent), strings.TrimSpace(client.IPAddress)
		row := Grant{UserID: accountID, IssuedEmail: account.Email, ExpiresAt: now.Add(ttl), UserAgent: client.UserAgent, IPAddress: client.IPAddress, CreatedAt: now}
		if reset {
			token, err := NewResetToken()
			if err != nil {
				return err
			}
			row.TokenHash = token.Digest()
			row.CredentialFingerprint = credentialFingerprint(account.PasswordHash)
			if err := tx.InsertGrant(kind, row); err != nil {
				return err
			}
			resetDelivery = PasswordResetDelivery{AccountID: account.ID, Recipient: account.Email, Token: token, ExpiresAt: row.ExpiresAt, Client: client}
		} else {
			token, err := NewVerificationToken()
			if err != nil {
				return err
			}
			row.TokenHash = token.Digest()
			if err := tx.InsertGrant(kind, row); err != nil {
				return err
			}
			verificationDelivery = EmailVerificationDelivery{AccountID: account.ID, Recipient: account.Email, Token: token, ExpiresAt: row.ExpiresAt, Client: client}
		}
		issued = true
		return nil
	})
	if err != nil || !issued {
		return GrantRequestResult{}, err
	}
	result := GrantRequestResult{}
	if reset {
		result.DeliveryError = grants.delivery.SendPasswordReset(ctx, resetDelivery)
		if grants.options.ExposeTokens {
			result.Token = resetDelivery.Token.Encode()
		}
	} else {
		result.DeliveryError = grants.delivery.SendEmailVerification(ctx, verificationDelivery)
		if grants.options.ExposeTokens {
			result.Token = verificationDelivery.Token.Encode()
		}
	}
	return result, nil
}

// ResetPassword claims one current grant, replaces the credential, and revokes all sessions atomically.
func (grants *Grants) ResetPassword(ctx context.Context, encoded, password string) error {
	token, err := ParseResetToken(encoded)
	if err != nil {
		return err
	}
	observed, err := grants.store.FindGrant(ctx, PasswordReset, token.Digest(), time.Now().UTC())
	if err != nil {
		return grantLookupError(err)
	}
	hash, err := grants.hash(password)
	if err != nil {
		return err
	}
	return grants.store.WithinGrants(ctx, func(tx GrantTx) error {
		account, err := lockGrantAccount(ctx, tx, observed.UserID)
		if err != nil {
			return grantLookupError(err)
		}
		if !account.Active || !grants.codec.HasLocalPassword(account.PasswordHash) {
			return ErrInvalidGrant
		}
		now := time.Now().UTC()
		if observed.TokenHash != token.Digest() || observed.IssuedEmail == "" || observed.IssuedEmail != account.Email || observed.CredentialFingerprint != credentialFingerprint(account.PasswordHash) {
			return ErrInvalidGrant
		}
		if err := tx.ClaimGrant(PasswordReset, observed, now); err != nil {
			return err
		}
		return grants.replace(tx, ctx, account.ID, hash, "", now)
	})
}

// ReplacePassword is the trusted operator reset path and revokes every existing session and reset grant.
func (grants *Grants) ReplacePassword(ctx context.Context, accountID int64, password string) error {
	hash, err := grants.hash(password)
	if err != nil {
		return err
	}
	return grants.store.WithinGrants(ctx, func(tx GrantTx) error {
		if _, err := lockGrantAccount(ctx, tx, accountID); err != nil {
			return grantLookupError(err)
		}
		return grants.replace(tx, ctx, accountID, hash, "", time.Now().UTC())
	})
}

// ChangePassword verifies the current credential and preserves only the caller's owned active session.
func (grants *Grants) ChangePassword(ctx context.Context, accountID int64, sessionID, currentPassword, password string) error {
	hash, err := grants.hash(password)
	if err != nil {
		return err
	}
	return grants.store.WithinGrants(ctx, func(tx GrantTx) error {
		account, err := lockGrantAccount(ctx, tx, accountID)
		if err != nil {
			return grantLookupError(err)
		}
		if !account.Active || !grants.codec.HasLocalPassword(account.PasswordHash) {
			return ErrInvalidGrant
		}
		ok, err := grants.codec.Verify(account.PasswordHash, currentPassword)
		if err != nil {
			return err
		}
		if !ok || sessionID == "" {
			return ErrInvalidGrant
		}
		now := time.Now().UTC()
		owned, err := tx.OwnsSession(accountID, sessionID, now)
		if err != nil {
			return err
		}
		if !owned {
			return ErrInvalidGrant
		}
		return grants.replace(tx, ctx, accountID, hash, sessionID, now)
	})
}

// replace applies targeted password writes before revocations under the account lock shared with login.
func (grants *Grants) replace(tx GrantTx, ctx context.Context, id int64, hash, keep string, now time.Time) error {
	if err := tx.SetPassword(ctx, id, hash, now); err != nil {
		return err
	}
	if err := tx.InvalidateGrants(PasswordReset, id, now); err != nil {
		return err
	}
	return tx.RevokeSessions(id, keep, now)
}

// VerifyEmail claims a grant only while its captured address remains the account's current address.
func (grants *Grants) VerifyEmail(ctx context.Context, encoded string) error {
	token, err := ParseVerificationToken(encoded)
	if err != nil {
		return err
	}
	observed, err := grants.store.FindGrant(ctx, EmailVerification, token.Digest(), time.Now().UTC())
	if err != nil {
		return grantLookupError(err)
	}
	return grants.store.WithinGrants(ctx, func(tx GrantTx) error {
		account, err := lockGrantAccount(ctx, tx, observed.UserID)
		if err != nil {
			return grantLookupError(err)
		}
		if !account.Active {
			return ErrInvalidGrant
		}
		now := time.Now().UTC()
		if observed.TokenHash != token.Digest() || observed.IssuedEmail == "" || observed.IssuedEmail != account.Email {
			return ErrInvalidGrant
		}
		if err := tx.ClaimGrant(EmailVerification, observed, now); err != nil {
			return err
		}
		return tx.VerifyEmail(ctx, account.ID, account.Email, now)
	})
}

// ChangeEmail clears verification and invalidates previous-address grants in the same transaction.
func (grants *Grants) ChangeEmail(ctx context.Context, accountID int64, email string) error {
	return grants.store.WithinGrants(ctx, func(tx GrantTx) error { return grants.ChangeEmailTx(ctx, tx, accountID, email) })
}

// ChangeEmailTx lets Project profile writes participate in the recovery-address transaction.
// The caller must use tx for its related domain writes and commit only after this method succeeds.
func (grants *Grants) ChangeEmailTx(ctx context.Context, tx GrantTx, accountID int64, email string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return ErrInvalidGrant
	}
	account, err := lockGrantAccount(ctx, tx, accountID)
	if err != nil {
		return grantLookupError(err)
	}
	if account.Email == email {
		return nil
	}
	now := time.Now().UTC()
	if err := tx.SetEmail(ctx, accountID, email, now); err != nil {
		return err
	}
	for _, kind := range []GrantKind{PasswordReset, EmailVerification} {
		if err := tx.InvalidateGrants(kind, accountID, now); err != nil {
			return err
		}
	}
	return nil
}

// lockGrantAccount rejects an inconsistent Project binding before any grant or credential writes.
func lockGrantAccount(ctx context.Context, tx GrantTx, id int64) (GrantAccount, error) {
	a, err := tx.Lock(ctx, id)
	if err != nil {
		return GrantAccount{}, err
	}
	if a.ID != id || id <= 0 {
		return GrantAccount{}, ErrAccountNotFound
	}
	return a, nil
}

// credentialFingerprint prevents grant rows from retaining a second copy of the password hash.
func credentialFingerprint(hash string) string {
	sum := sha256.Sum256([]byte(hash))
	return hex.EncodeToString(sum[:])
}

// grantLookupError separates expected recovery denials from operational database errors.
func grantLookupError(err error) error {
	if grantAccountMissing(err) {
		return ErrInvalidGrant
	}
	return err
}

// grantAccountMissing recognizes portable account denials.
func grantAccountMissing(err error) bool {
	return errors.Is(err, ErrAccountNotFound)
}
