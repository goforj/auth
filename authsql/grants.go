package authsql

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/goforj/auth"
)

// GrantStore binds recovery operations to a PostgreSQL pool.
type GrantStore struct {
	store *Store
	bind  func(Executor) auth.GrantAccounts
}

// Grants reuses the login directory for eligibility and the stock recovery columns by default.
func (s *Store) Grants() GrantStore { return GrantStore{s, DefaultGrantAccounts} }

// WithAccounts replaces only the Project's account mapping.
func (s GrantStore) WithAccounts(bind func(Executor) auth.GrantAccounts) GrantStore {
	s.bind = bind
	return s
}

// DefaultGrantAccounts supplies stock credential and address operations for decorators.
func DefaultGrantAccounts(q Executor) auth.GrantAccounts { return grantAccounts{q} }

// grantAccounts writes only the fields owned by the recovery workflow.
type grantAccounts struct{ q Executor }

// readAccount normalizes missing rows for both lookup and authoritative reads.
func (a grantAccounts) readAccount(ctx context.Context, query string, value any) (auth.GrantAccount, error) {
	var row auth.GrantAccount
	err := a.q.QueryRowContext(ctx, "SELECT id,email,password_hash,active,email_verified_at FROM users WHERE "+query, value).Scan(&row.ID, &row.Email, &row.PasswordHash, &row.Active, &row.EmailVerifiedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = auth.ErrAccountNotFound
	}
	return row, err
}

// ByLogin uses the same identifier ordering as password login.
func (a grantAccounts) ByLogin(ctx context.Context, name string) (auth.GrantAccount, error) {
	return a.readAccount(ctx, "lower(username)=$1 OR lower(email)=$1 ORDER BY id LIMIT 1", name)
}

// Lock serializes grant mutations with login and account changes.
func (a grantAccounts) Lock(ctx context.Context, id int64) (auth.GrantAccount, error) {
	return a.readAccount(ctx, "id=$1 FOR UPDATE", id)
}

// SetPassword clears lockout counters without changing Project fields.
func (a grantAccounts) SetPassword(ctx context.Context, id int64, hash string, now time.Time) error {
	return requireOne(a.q.ExecContext(ctx, "UPDATE users SET password_hash=$2,failed_login_attempts=0,locked_until=NULL,last_seen_at=$3,updated_at=$3 WHERE id=$1", id, hash, now))
}

// SetEmail clears verification on a new recovery address.
func (a grantAccounts) SetEmail(ctx context.Context, id int64, email string, now time.Time) error {
	return requireOne(a.q.ExecContext(ctx, "UPDATE users SET email=$2,email_verified_at=NULL,updated_at=$3 WHERE id=$1", id, email, now))
}

// VerifyEmail guards the exact address observed under the account lock.
func (a grantAccounts) VerifyEmail(ctx context.Context, id int64, email string, now time.Time) error {
	return requireOne(a.q.ExecContext(ctx, "UPDATE users SET email_verified_at=$3,last_seen_at=$3,updated_at=$3 WHERE id=$1 AND email=$2", id, email, now))
}

// requireOne prevents a missed conditional write from committing a partial transition.
func requireOne(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return auth.ErrInvalidGrant
	}
	return nil
}

// ByLogin performs an initial lookup outside the account transaction.
func (s GrantStore) ByLogin(ctx context.Context, name string) (auth.GrantAccount, error) {
	return s.bind(s.store.db).ByLogin(ctx, name)
}

// grantTable restricts SQL identifiers to the established recovery tables.
func grantTable(k auth.GrantKind) string {
	if k == auth.PasswordReset {
		return "auth_password_resets"
	}
	return "auth_email_verifications"
}

// FindGrant excludes expired links before performing password work.
func (s GrantStore) FindGrant(ctx context.Context, k auth.GrantKind, digest string, now time.Time) (auth.Grant, error) {
	var g auth.Grant
	fields := "id,user_id,token_hash,issued_email,expires_at,created_at"
	dest := []any{&g.ID, &g.UserID, &g.TokenHash, &g.IssuedEmail, &g.ExpiresAt, &g.CreatedAt}
	if k == auth.PasswordReset {
		fields += ",credential_fingerprint"
		dest = append(dest, &g.CredentialFingerprint)
	}
	err := s.store.db.QueryRowContext(ctx, "SELECT "+fields+" FROM "+grantTable(k)+" WHERE token_hash=$1 AND used_at IS NULL AND expires_at>$2", digest, now).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		err = auth.ErrInvalidGrant
	}
	return g, err
}

// WithinGrants returns only after the account and all related changes commit.
func (s GrantStore) WithinGrants(ctx context.Context, work func(auth.GrantTx) error) error {
	return transaction(ctx, s.store.db, func(tx *sql.Tx) error { return work(s.BindTx(ctx, tx)) })
}

// BindTx lets Project profile changes and grant invalidation share an existing transaction.
func (s GrantStore) BindTx(ctx context.Context, tx *sql.Tx) auth.GrantTx {
	return grantTx{s.bind(tx), ctx, s.store.bindTx(tx)}
}

// grantTx confines all writes to the supplied transaction.
type grantTx struct {
	auth.GrantAccounts
	ctx context.Context
	tx  *Tx
}

// Lock applies the Project directory after locking the recovery account.
func (t grantTx) Lock(ctx context.Context, id int64) (auth.GrantAccount, error) {
	a, err := t.GrantAccounts.Lock(ctx, id)
	if err != nil {
		return auth.GrantAccount{}, err
	}
	a.Active, err = t.tx.Eligible(ctx, id, a.Active)
	return a, err
}

// RecentGrant checks for an outstanding link inside the resend interval.
func (t grantTx) RecentGrant(k auth.GrantKind, id int64, since, now time.Time) (bool, error) {
	var recent bool
	err := t.tx.QueryRowContext(t.ctx, "SELECT EXISTS(SELECT 1 FROM "+grantTable(k)+" WHERE user_id=$1 AND used_at IS NULL AND created_at>$2 AND expires_at>$3)", id, since, now).Scan(&recent)
	return recent, err
}

// InvalidateGrants leaves historical timestamps intact.
func (t grantTx) InvalidateGrants(k auth.GrantKind, id int64, now time.Time) error {
	_, err := t.tx.ExecContext(t.ctx, "UPDATE "+grantTable(k)+" SET used_at=$2,updated_at=$2 WHERE user_id=$1 AND used_at IS NULL", id, now)
	return err
}

// InsertGrant stores only a digest alongside its address and optional credential binding.
func (t grantTx) InsertGrant(k auth.GrantKind, g auth.Grant) error {
	fields := "user_id,token_hash,issued_email,expires_at,created_at,updated_at,user_agent,ip_address"
	values := "$1,$2,$3,$4,$5,$5,$6,$7"
	args := []any{g.UserID, g.TokenHash, g.IssuedEmail, g.ExpiresAt, g.CreatedAt, g.UserAgent, g.IPAddress}
	if k == auth.PasswordReset {
		fields += ",credential_fingerprint"
		values += ",$8"
		args = append(args, g.CredentialFingerprint)
	}
	_, err := t.tx.ExecContext(t.ctx, "INSERT INTO "+grantTable(k)+"("+fields+") VALUES("+values+")", args...)
	return err
}

// ClaimGrant consumes a single usable link with its original identity and bindings.
func (t grantTx) ClaimGrant(k auth.GrantKind, g auth.Grant, now time.Time) error {
	query := "UPDATE " + grantTable(k) + " SET used_at=$1,updated_at=$1 WHERE id=$2 AND user_id=$3 AND token_hash=$4 AND issued_email=$5 AND used_at IS NULL AND expires_at>$1"
	args := []any{now, g.ID, g.UserID, g.TokenHash, g.IssuedEmail}
	if k == auth.PasswordReset {
		query += " AND credential_fingerprint=$6"
		args = append(args, g.CredentialFingerprint)
	}
	return requireOne(t.tx.ExecContext(t.ctx, query, args...))
}

// OwnsSession checks that a password change can retain the caller's session.
func (t grantTx) OwnsSession(id int64, sid string, now time.Time) (bool, error) {
	var active bool
	err := t.tx.QueryRowContext(t.ctx, "SELECT EXISTS(SELECT 1 FROM auth_sessions WHERE user_id=$1 AND id=$2 AND revoked_at IS NULL AND expires_at>$3)", id, sid, now).Scan(&active)
	return active, err
}

// RevokeSessions preserves only a previously authorized session.
func (t grantTx) RevokeSessions(id int64, keep string, now time.Time) error {
	_, err := t.tx.ExecContext(t.ctx, "UPDATE auth_sessions SET revoked_at=$2,updated_at=$2 WHERE user_id=$1 AND revoked_at IS NULL AND ($3='' OR id<>$3)", id, now, keep)
	return err
}
