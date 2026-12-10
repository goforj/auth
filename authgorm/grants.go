package authgorm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/goforj/auth"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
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
	open      func() (*gorm.DB, error)
	bind      func(*gorm.DB) GrantAccounts
	passwords auth.PasswordPolicy
	delivery  auth.GrantDelivery
	options   GrantOptions
}

// NewGrants binds recovery collaborators without opening the database or running migrations.
func NewGrants(open func() (*gorm.DB, error), bind func(*gorm.DB) GrantAccounts, passwords auth.PasswordPolicy, delivery auth.GrantDelivery, options GrantOptions) *Grants {
	if options.ResetTTL <= 0 {
		options.ResetTTL = time.Hour
	}
	if options.VerificationTTL <= 0 {
		options.VerificationTTL = 24 * time.Hour
	}
	return &Grants{open: open, bind: bind, passwords: passwords, delivery: delivery, options: options}
}

// grantRecord preserves the shared legacy grant columns and adds an explicit recovery-address binding.
type grantRecord struct {
	ID          int64 `gorm:"primaryKey;autoIncrement"`
	UserID      int64
	TokenHash   string
	IssuedEmail string
	ExpiresAt   time.Time
	UsedAt      *time.Time
	UserAgent   string
	IPAddress   string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// resetGrant binds recovery to the irreversible fingerprint of the credential present at issuance.
type resetGrant struct {
	Fields                grantRecord `gorm:"embedded"`
	CredentialFingerprint string
}

// TableName preserves the existing password-reset table and migration stream.
func (resetGrant) TableName() string { return "auth_password_resets" }

// verificationGrant binds a verification to its original recovery address.
type verificationGrant struct {
	Fields grantRecord `gorm:"embedded"`
}

// TableName preserves the existing verification table and migration stream.
func (verificationGrant) TableName() string { return "auth_email_verifications" }

// RequestPasswordReset accepts missing, inactive, throttled, delivered, and delivery-failed requests uniformly.
// Infrastructure failures remain errors for private reporting; delivery failures are private result metadata.
func (grants *Grants) RequestPasswordReset(ctx context.Context, login string, client auth.GrantClient) (auth.GrantRequestResult, error) {
	login = strings.ToLower(strings.TrimSpace(login))
	if login == "" {
		return auth.GrantRequestResult{}, nil
	}
	db, err := grants.open()
	if err != nil {
		return auth.GrantRequestResult{}, err
	}
	account, err := grants.bind(db).ByLogin(ctx, login)
	if grantAccountMissing(err) {
		return auth.GrantRequestResult{}, nil
	}
	if err != nil {
		return auth.GrantRequestResult{}, err
	}
	return grants.issue(ctx, db, account.ID, true, client)
}

// RequestEmailVerification issues an address-bound grant for a trusted, committed account ID.
func (grants *Grants) RequestEmailVerification(ctx context.Context, accountID int64, client auth.GrantClient) (auth.GrantRequestResult, error) {
	db, err := grants.open()
	if err != nil {
		return auth.GrantRequestResult{}, err
	}
	return grants.issue(ctx, db, accountID, false, client)
}

// issue serializes resends with account changes and commits before invoking the external delivery dependency.
func (grants *Grants) issue(ctx context.Context, db *gorm.DB, accountID int64, reset bool, client auth.GrantClient) (auth.GrantRequestResult, error) {
	var resetDelivery auth.PasswordResetDelivery
	var verificationDelivery auth.EmailVerificationDelivery
	issued := false
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		account, err := grants.bind(tx).Lock(ctx, accountID)
		if grantAccountMissing(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !account.Active || account.Email == "" || (reset && !hasLocalPassword(account.PasswordHash)) || (!reset && account.EmailVerifiedAt != nil) {
			return nil
		}
		now := time.Now().UTC()
		table, interval, ttl := "auth_email_verifications", grants.options.VerificationResendInterval, grants.options.VerificationTTL
		if reset {
			table, interval, ttl = "auth_password_resets", grants.options.ResetResendInterval, grants.options.ResetTTL
		}
		if interval > 0 {
			var count int64
			if err := tx.Table(table).Where("user_id = ? AND used_at IS NULL AND expires_at > ? AND created_at > ?", accountID, now, now.Add(-interval)).Count(&count).Error; err != nil {
				return err
			}
			if count > 0 {
				return nil
			}
		}
		if err := invalidateGrants(tx, table, accountID, now); err != nil {
			return err
		}
		client.UserAgent, client.IPAddress = strings.TrimSpace(client.UserAgent), strings.TrimSpace(client.IPAddress)
		row := grantRecord{UserID: accountID, IssuedEmail: account.Email, ExpiresAt: now.Add(ttl), UserAgent: client.UserAgent, IPAddress: client.IPAddress, CreatedAt: now, UpdatedAt: now}
		if reset {
			token, err := auth.NewResetToken()
			if err != nil {
				return err
			}
			row.TokenHash = token.Digest()
			if err := tx.Create(&resetGrant{Fields: row, CredentialFingerprint: credentialFingerprint(account.PasswordHash)}).Error; err != nil {
				return err
			}
			resetDelivery = auth.PasswordResetDelivery{AccountID: account.ID, Recipient: account.Email, Token: token, ExpiresAt: row.ExpiresAt, Client: client}
		} else {
			token, err := auth.NewVerificationToken()
			if err != nil {
				return err
			}
			row.TokenHash = token.Digest()
			if err := tx.Create(&verificationGrant{Fields: row}).Error; err != nil {
				return err
			}
			verificationDelivery = auth.EmailVerificationDelivery{AccountID: account.ID, Recipient: account.Email, Token: token, ExpiresAt: row.ExpiresAt, Client: client}
		}
		issued = true
		return nil
	})
	if err != nil || !issued {
		return auth.GrantRequestResult{}, err
	}
	result := auth.GrantRequestResult{}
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
	token, err := auth.ParseResetToken(encoded)
	if err != nil {
		return err
	}
	db, err := grants.open()
	if err != nil {
		return err
	}
	var observed resetGrant
	if err := db.WithContext(ctx).Where("token_hash = ? AND used_at IS NULL AND expires_at > ?", token.Digest(), time.Now().UTC()).Take(&observed).Error; err != nil {
		return grantLookupError(err)
	}
	hash, err := grants.passwords.Hash(password)
	if err != nil {
		return err
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		accounts := grants.bind(tx)
		account, err := accounts.Lock(ctx, observed.Fields.UserID)
		if err != nil {
			return grantLookupError(err)
		}
		if !account.Active || !hasLocalPassword(account.PasswordHash) {
			return auth.ErrInvalidGrant
		}
		now := time.Now().UTC()
		claim := tx.Model(&resetGrant{}).Where("id = ? AND token_hash = ? AND user_id = ? AND used_at IS NULL AND expires_at > ? AND issued_email = ? AND credential_fingerprint = ?", observed.Fields.ID, token.Digest(), account.ID, now, account.Email, credentialFingerprint(account.PasswordHash)).Updates(map[string]any{"used_at": now, "updated_at": now})
		if claim.Error != nil {
			return claim.Error
		}
		if claim.RowsAffected != 1 {
			return auth.ErrInvalidGrant
		}
		return grants.replace(tx, accounts, ctx, account.ID, hash, "", now)
	})
}

// ReplacePassword is the trusted operator reset path and revokes every existing session and reset grant.
func (grants *Grants) ReplacePassword(ctx context.Context, accountID int64, password string) error {
	hash, err := grants.passwords.Hash(password)
	if err != nil {
		return err
	}
	db, err := grants.open()
	if err != nil {
		return err
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		accounts := grants.bind(tx)
		if _, err := accounts.Lock(ctx, accountID); err != nil {
			return grantLookupError(err)
		}
		return grants.replace(tx, accounts, ctx, accountID, hash, "", time.Now().UTC())
	})
}

// ChangePassword verifies the current credential and preserves only the caller's owned active session.
func (grants *Grants) ChangePassword(ctx context.Context, accountID int64, sessionID, currentPassword, password string) error {
	hash, err := grants.passwords.Hash(password)
	if err != nil {
		return err
	}
	db, err := grants.open()
	if err != nil {
		return err
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		accounts := grants.bind(tx)
		account, err := accounts.Lock(ctx, accountID)
		if err != nil {
			return grantLookupError(err)
		}
		if !account.Active || !hasLocalPassword(account.PasswordHash) || bcrypt.CompareHashAndPassword([]byte(account.PasswordHash), []byte(currentPassword)) != nil {
			return auth.ErrInvalidGrant
		}
		now := time.Now().UTC()
		var count int64
		if err := tx.Table("auth_sessions").Where("id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?", sessionID, accountID, now).Count(&count).Error; err != nil {
			return err
		}
		if count != 1 {
			return auth.ErrInvalidGrant
		}
		return grants.replace(tx, accounts, ctx, accountID, hash, sessionID, now)
	})
}

// replace applies targeted password writes before revocations under the account lock shared with login.
func (grants *Grants) replace(tx *gorm.DB, accounts GrantAccounts, ctx context.Context, id int64, hash, keep string, now time.Time) error {
	if err := accounts.SetPassword(ctx, id, hash, now); err != nil {
		return err
	}
	if err := invalidateGrants(tx, "auth_password_resets", id, now); err != nil {
		return err
	}
	query := tx.Table("auth_sessions").Where("user_id = ? AND revoked_at IS NULL", id)
	if keep != "" {
		query = query.Where("id <> ?", keep)
	}
	return query.Updates(map[string]any{"revoked_at": now, "updated_at": now}).Error
}

// VerifyEmail claims a grant only while its captured address remains the account's current address.
func (grants *Grants) VerifyEmail(ctx context.Context, encoded string) error {
	token, err := auth.ParseVerificationToken(encoded)
	if err != nil {
		return err
	}
	db, err := grants.open()
	if err != nil {
		return err
	}
	var observed verificationGrant
	if err := db.WithContext(ctx).Where("token_hash = ?", token.Digest()).Take(&observed).Error; err != nil {
		return grantLookupError(err)
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		accounts := grants.bind(tx)
		account, err := accounts.Lock(ctx, observed.Fields.UserID)
		if err != nil {
			return grantLookupError(err)
		}
		if !account.Active || observed.Fields.IssuedEmail == "" || observed.Fields.IssuedEmail != account.Email {
			return auth.ErrInvalidGrant
		}
		now := time.Now().UTC()
		claim := tx.Model(&verificationGrant{}).Where("id = ? AND token_hash = ? AND used_at IS NULL AND expires_at > ? AND issued_email = ?", observed.Fields.ID, token.Digest(), now, account.Email).Updates(map[string]any{"used_at": now, "updated_at": now})
		if claim.Error != nil {
			return claim.Error
		}
		if claim.RowsAffected != 1 {
			return auth.ErrInvalidGrant
		}
		return accounts.VerifyEmail(ctx, account.ID, account.Email, now)
	})
}

// ChangeEmail clears verification and invalidates previous-address grants in the same transaction.
func (grants *Grants) ChangeEmail(ctx context.Context, accountID int64, email string) error {
	db, err := grants.open()
	if err != nil {
		return err
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error { return grants.ChangeEmailTx(ctx, tx, accountID, email) })
}

// ChangeEmailTx lets Project profile writes participate in the recovery-address transaction.
// The caller must use tx for its related domain writes and commit only after this method succeeds.
func (grants *Grants) ChangeEmailTx(ctx context.Context, tx *gorm.DB, accountID int64, email string) error {
	tx = tx.WithContext(ctx)
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return auth.ErrInvalidGrant
	}
	accounts := grants.bind(tx)
	account, err := accounts.Lock(ctx, accountID)
	if err != nil {
		return grantLookupError(err)
	}
	if account.Email == email {
		return nil
	}
	now := time.Now().UTC()
	if err := accounts.SetEmail(ctx, accountID, email, now); err != nil {
		return err
	}
	for _, table := range []string{"auth_password_resets", "auth_email_verifications"} {
		if err := invalidateGrants(tx, table, accountID, now); err != nil {
			return err
		}
	}
	return nil
}

// invalidateGrants closes previous grants without deleting audit history or changing used timestamps twice.
func invalidateGrants(tx *gorm.DB, table string, accountID int64, now time.Time) error {
	return tx.Table(table).Where("user_id = ? AND used_at IS NULL", accountID).Updates(map[string]any{"used_at": now, "updated_at": now}).Error
}

// credentialFingerprint prevents grant rows from retaining a second copy of the password hash.
func credentialFingerprint(hash string) string {
	sum := sha256.Sum256([]byte(hash))
	return hex.EncodeToString(sum[:])
}

// grantLookupError separates expected recovery denials from operational database errors.
func grantLookupError(err error) error {
	if grantAccountMissing(err) {
		return auth.ErrInvalidGrant
	}
	return err
}

// grantAccountMissing accepts portable account bindings and existing GORM adapters alike.
func grantAccountMissing(err error) bool {
	return errors.Is(err, auth.ErrAccountNotFound) || errors.Is(err, gorm.ErrRecordNotFound)
}
