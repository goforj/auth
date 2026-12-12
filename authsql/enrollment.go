package authsql

import (
	"context"
	"database/sql"
	"strings"

	"github.com/goforj/auth"
)

// transaction rolls back on callback errors and panics and propagates deferred constraints.
func transaction(ctx context.Context, db *sql.DB, work func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := work(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Enrollment passes the real transaction to the Project's registration callback.
func (s *Store) Enrollment(policy auth.PasswordPolicy) auth.Enrollment[*sql.Tx] {
	return auth.NewEnrollment(func(ctx context.Context, work func(*sql.Tx) error) error { return transaction(ctx, s.db, work) }, policy)
}

// CreateAccount inserts the stock PostgreSQL account fields inside an enrollment transaction.
func CreateAccount(ctx context.Context, tx *sql.Tx, a auth.NewAccount) (int64, error) {
	var id int64
	err := tx.QueryRowContext(ctx, "INSERT INTO users(username,email,password_hash,display_name,active) VALUES($1,$2,$3,$4,$5) RETURNING id", strings.TrimSpace(a.Username), strings.TrimSpace(a.Email), a.PasswordHash, a.DisplayName, a.Active).Scan(&id)
	return id, err
}
