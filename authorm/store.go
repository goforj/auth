// Package authorm binds GoForj auth to native goforj.dev/orm transactions.
package authorm

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authorm/internal/account"
	"github.com/goforj/auth/internal/owners"
	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/ormsession"
	"goforj.dev/orm"
)

// Store shares one transaction boundary across account, session and identity writes.
type Store struct {
	db      orm.DB
	dialect orm.Dialect
	insert  func(context.Context, orm.DB, NewAccount) (int64, error)
	bind    func(orm.DB, auth.Accounts) auth.Accounts
}

// New uses the caller's writer for account and session reads. Pass the dialect
// used to open db so row locking matches the database.
func New(db orm.DB, dialect orm.Dialect) *Store {
	switch dialect {
	case orm.SQLite, orm.MySQL, orm.Postgres:
		return &Store{db: db.Primary(), dialect: dialect, insert: CreateAccount}
	default:
		panic("authorm: unknown dialect")
	}
}

// WithAccounts lets a Project decorate credential lookup and eligibility per transaction.
func (s Store) WithAccounts(bind func(orm.DB, auth.Accounts) auth.Accounts) *Store {
	s.bind = bind
	return &s
}

// accounts shares the eligibility rule across every workflow.
func (s Store) accounts() auth.Accounts {
	if s.bind != nil {
		return s.bind(s.db, directory{s})
	}
	return directory{s}
}

// NewAccount contains prepared fields for either password or provider enrollment.
type NewAccount struct {
	auth.NewAccount
	AvatarURL       string
	EmailVerifiedAt *time.Time
}

// WithCreateAccount replaces both inserts and leaves provider preparation in the driver.
// Return the generated ID only after all related Project writes on tx succeed.
func (s Store) WithCreateAccount(insert func(context.Context, orm.DB, NewAccount) (int64, error)) *Store {
	s.insert = insert
	return &s
}

// CreateAccount writes stock fields through the enrollment transaction.
func CreateAccount(ctx context.Context, tx orm.DB, a NewAccount) (int64, error) {
	u := account.User{
		Username:        strings.TrimSpace(a.Username),
		Email:           strings.TrimSpace(a.Email),
		DisplayName:     a.DisplayName,
		AvatarURL:       a.AvatarURL,
		PasswordHash:    a.PasswordHash,
		Active:          a.Active,
		EmailVerifiedAt: a.EmailVerifiedAt,
	}
	if err := tx.Query[account.User]().InsertWithDefaults(ctx, &u, "created_at", "updated_at"); err != nil {
		return 0, err
	}
	return u.ID, nil
}

// CreateLocal validates and hashes before opening the enrollment transaction.
func (s Store) CreateLocal(ctx context.Context, policy auth.PasswordPolicy, input auth.LocalCredentials) (int64, error) {
	enroll := auth.NewEnrollment(s.db.Transaction, policy)
	return enroll.CreateLocal(ctx, input, func(ctx context.Context, tx orm.DB, a auth.NewAccount) (int64, error) {
		return s.insert(ctx, tx, NewAccount{NewAccount: a})
	})
}

// within reserves the SQLite writer before reading, avoiding a deferred read-to-write upgrade.
// Server databases instead lock individual rows in account-first order.
func (s Store) within(ctx context.Context, work func(Store) error) error {
	return s.db.Transaction(ctx, func(tx orm.DB) error {
		s.db = tx
		if s.dialect == orm.SQLite {
			_, err := tx.Query[ormsession.Record]().
				Where("id IS NULL").
				UpdateColumn(ctx, "revoked_at", nil)
			if err != nil {
				return err
			}
		}
		return work(s)
	})
}

// locked serializes changes to the same user across all authentication flows.
func (s Store) locked(ctx context.Context, id int64) (account.User, error) {
	q := s.db.Query[account.User]()
	if s.dialect != orm.SQLite {
		q = q.ForUpdate()
	}
	u, err := q.ByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		err = auth.ErrAccountNotFound
	}
	return u, err
}

// lookup uses the configured ORM session so account policies apply before matching.
func (s Store) lookup(ctx context.Context, name string, emailOnly bool) (account.User, error) {
	if name == "" {
		return account.User{}, auth.ErrAccountNotFound
	}
	match := account.Users().Email.Lower().Eq(name)
	if !emailOnly {
		match = match.Or(account.Users().Username.Lower().Eq(name))
	}
	u, err := s.db.Query[account.User]().
		Filter(match).
		Sort(account.Users().ID.Asc()).
		First(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return account.User{}, auth.ErrAccountNotFound
	}
	if err != nil {
		return account.User{}, err
	}
	if !strings.EqualFold(u.Email, name) && (emailOnly || !strings.EqualFold(u.Username, name)) {
		return account.User{}, auth.ErrAccountNotFound
	}
	return u, nil
}

// Sessions exposes the same native queries for Project session management.
func (s Store) Sessions() ormsession.Store { return ormsession.New(s.db) }

// ActiveSession requires a currently eligible owner even with a valid digest.
func (s Store) ActiveSession(ctx context.Context, id string, now time.Time) (auth.ActiveSession, error) {
	a, err := s.Sessions().ActiveSession(ctx, id, now)
	if err != nil {
		return auth.ActiveSession{}, err
	}
	owner, err := owners.Lookup(ctx, s.accounts(), a.AccountID, false)
	if err != nil {
		return auth.ActiveSession{}, err
	}
	a.Username = owner.Username
	return a, nil
}

// RotateDigest locks the owner before checking the session snapshot.
func (s Store) RotateDigest(ctx context.Context, a auth.ActiveSession, next string, deadline time.Time, client session.Client) error {
	return s.within(ctx, func(tx Store) error {
		owner, err := owners.Lookup(ctx, tx.accounts(), a.AccountID, true)
		if err != nil {
			return err
		}
		if owner.Username != a.Username {
			return auth.ErrBrowserUnauthorized
		}
		return tx.Sessions().RotateDigest(ctx, a, next, deadline, client)
	})
}

// Revoke checks ownership at the point of mutation.
func (s Store) Revoke(ctx context.Context, id int64, sid string) error {
	return s.Sessions().Revoke(ctx, id, sid)
}
