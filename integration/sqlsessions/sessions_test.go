package sqlsessions_test

import (
	"context"
	_ "embed"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/goforj/auth/session"
	"github.com/goforj/auth/session/gormsession"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// mysqlSchema preserves the generated Project's production timestamp precision and foreign key.
//
//go:embed testdata/mysql.sql
var mysqlSchema string

// postgresSchema preserves the generated Project's production timestamp precision and foreign key.
//
//go:embed testdata/postgres.sql
var postgresSchema string

// TestSQLSessions runs the same committed-state contract against independent pools on both servers.
func TestSQLSessions(t *testing.T) {
	pgDSN, myDSN := os.Getenv("SQLSESSIONS_POSTGRES_DSN"), os.Getenv("SQLSESSIONS_MYSQL_DSN")
	if pgDSN == "" && myDSN == "" {
		t.Skip("set SQLSESSIONS_POSTGRES_DSN and SQLSESSIONS_MYSQL_DSN to disposable databases")
	}
	if pgDSN == "" || myDSN == "" {
		t.Fatal("both SQL session databases are required for conformance")
	}
	for _, backend := range []struct {
		name      string
		dialector gorm.Dialector
		schema    string
		userID    string
		precision time.Duration
	}{
		{"postgres", postgres.Open(pgDSN), postgresSchema, "BIGINT", time.Microsecond},
		{"mysql", mysql.Open(myDSN), mysqlSchema, "BIGINT UNSIGNED", time.Second},
	} {
		t.Run(backend.name, func(t *testing.T) {
			db, first := openStore(t, backend.dialector, time.Hour)
			otherDB, other := openStore(t, backend.dialector, time.Hour)
			firstPool, _ := db.DB()
			otherPool, _ := otherDB.DB()
			if firstPool == otherPool {
				t.Fatal("stores must use independent connection pools")
			}
			for _, statement := range []string{
				"DROP TABLE IF EXISTS auth_sessions", "DROP TABLE IF EXISTS users",
				"CREATE TABLE users (id " + backend.userID + " PRIMARY KEY)",
				"INSERT INTO users (id) VALUES (42), (43)",
			} {
				if err := db.Exec(statement).Error; err != nil {
					t.Fatal(err)
				}
			}
			for _, statement := range strings.Split(backend.schema, ";") {
				if strings.TrimSpace(statement) != "" {
					if err := db.Exec(statement).Error; err != nil {
						t.Fatal(err)
					}
				}
			}
			t.Cleanup(func() {
				for _, statement := range []string{"DROP TABLE auth_sessions", "DROP TABLE users"} {
					if err := db.Exec(statement).Error; err != nil {
						t.Error(err)
					}
				}
			})
			t.Run("rotation", func(t *testing.T) { checkRotation(t, first, other, backend.precision) })
			t.Run("revocation", func(t *testing.T) { checkRevocation(t, first, other) })
			t.Run("expiry", func(t *testing.T) { checkExpiry(t, db, first, other) })
			t.Run("timestamps", func(t *testing.T) { checkTimestamps(t, db, first, other, backend.precision) })
			t.Run("repeated-renewal", func(t *testing.T) { checkRepeatedRenewal(t, first, other) })
			if backend.name == "mysql" {
				t.Run("precision migration", func(t *testing.T) { checkPrecisionMigration(t, db, first, other) })
			}
			t.Run("browser migration and rotation", func(t *testing.T) { checkBrowserMigration(t, backend.name, db, otherDB, first) })
		})
	}
}

// checkRepeatedRenewal requires a current refresh to remain usable when timestamps share a stored second.
func checkRepeatedRenewal(t *testing.T, first, other *gormsession.Store) {
	t.Helper()
	ctx := context.Background()
	_, token, err := first.Create(ctx, 42, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		for _, store := range []*gormsession.Store{first, other} {
			if _, err := store.Renew(ctx, token, time.Hour, gormsession.Client{}); err != nil {
				t.Fatalf("current refresh rejected on renewal %d: %v", i, err)
			}
		}
	}
}

// openStore gives each simulated App its own pool and leaves schema ownership with the Project fixture.
func openStore(t *testing.T, dialector gorm.Dialector, idle time.Duration) (*gorm.DB, *gormsession.Store) {
	t.Helper()
	db, err := gorm.Open(dialector, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(4)
	t.Cleanup(func() {
		if err := pool.Close(); err != nil {
			t.Error(err)
		}
	})
	return db, gormsession.New(func() (*gorm.DB, error) { return db, nil }, idle)
}

// checkRotation verifies a successful refresh means a committed digest visible to every pool.
func checkRotation(t *testing.T, first, other *gormsession.Store, precision time.Duration) {
	t.Helper()
	ctx := context.Background()
	for attempt := 0; attempt < 10; attempt++ {
		row, original, err := first.Create(ctx, 42, time.Hour, gormsession.Client{})
		if err != nil {
			t.Fatal(err)
		}
		type result struct {
			token   session.RefreshToken
			expires time.Time
			err     error
		}
		start := make(chan struct{})
		results := make(chan result, 2)
		for _, store := range []*gormsession.Store{first, other} {
			go func(store *gormsession.Store) {
				<-start
				token, expires, err := store.Rotate(ctx, original, time.Hour, gormsession.Client{UserAgent: "rotated"})
				results <- result{token, expires, err}
			}(store)
		}
		close(start)
		var winner result
		accepted, rejected := 0, 0
		for i := 0; i < 2; i++ {
			got := <-results
			switch {
			case got.err == nil:
				accepted++
				winner = got
			case errors.Is(got.err, gormsession.ErrInactive):
				rejected++
			default:
				t.Errorf("rotation failed: %v", got.err)
			}
		}
		if accepted != 1 || rejected != 1 {
			t.Fatalf("accepted %d, rejected %d", accepted, rejected)
		}
		for _, store := range []*gormsession.Store{first, other} {
			persisted, err := store.Active(ctx, row.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !winner.token.Matches(persisted.RefreshTokenHash) || original.Matches(persisted.RefreshTokenHash) {
				t.Fatal("committed digest does not match the sole successful refresh")
			}
			if persisted.RefreshRotatedAt == nil || persisted.UserAgent != "rotated" {
				t.Fatal("missing committed rotation metadata")
			}
			checkTime(t, persisted.ExpiresAt, winner.expires, precision)
			if _, _, err := store.Rotate(ctx, original, time.Hour, gormsession.Client{}); !errors.Is(err, gormsession.ErrInactive) {
				t.Fatalf("replayed refresh: %v", err)
			}
			if _, err := store.Renew(ctx, original, time.Hour, gormsession.Client{}); !errors.Is(err, gormsession.ErrInactive) {
				t.Fatalf("renewed stale refresh: %v", err)
			}
		}
		if _, err := other.Renew(ctx, winner.token, 2*time.Hour, gormsession.Client{}); err != nil {
			t.Fatal(err)
		}
	}
}

// checkRevocation checks ownership and irreversible logout through the other pool.
func checkRevocation(t *testing.T, first, other *gormsession.Store) {
	t.Helper()
	ctx := context.Background()
	row, token, err := first.Create(ctx, 42, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Revoke(ctx, 43, row.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Active(ctx, row.ID); err != nil {
		t.Fatalf("wrong owner revoked session: %v", err)
	}
	if err := other.Revoke(ctx, 42, row.ID); err != nil {
		t.Fatal(err)
	}
	if err := first.Revoke(ctx, 42, row.ID); err != nil {
		t.Fatal(err)
	}
	for _, store := range []*gormsession.Store{first, other} {
		checkInactive(t, store, token)
	}
}

// checkExpiry checks absolute and idle expiration, including the legacy NULL last-seen fallback.
func checkExpiry(t *testing.T, db *gorm.DB, first, other *gormsession.Store) {
	t.Helper()
	for _, column := range []string{"expires_at", "last_seen_at", "created_at"} {
		t.Run(column, func(t *testing.T) {
			row, token, err := first.Create(context.Background(), 42, time.Hour, gormsession.Client{})
			if err != nil {
				t.Fatal(err)
			}
			changes := map[string]any{column: time.Now().UTC().Add(-2 * time.Hour)}
			if column == "created_at" {
				changes["last_seen_at"] = nil
			}
			if err := db.Model(&row).Updates(changes).Error; err != nil {
				t.Fatal(err)
			}
			checkInactive(t, other, token)
		})
	}
}

// checkInactive requires reads and both refresh paths to agree on the committed denial.
func checkInactive(t *testing.T, store *gormsession.Store, token session.RefreshToken) {
	t.Helper()
	ctx := context.Background()
	_, active := store.Active(ctx, token.SessionID())
	_, renew := store.Renew(ctx, token, time.Hour, gormsession.Client{})
	_, _, rotate := store.Rotate(ctx, token, time.Hour, gormsession.Client{})
	for i, err := range []error{active, renew, rotate} {
		if !errors.Is(err, gormsession.ErrInactive) {
			t.Errorf("operation %d: got %v, want inactive", i, err)
		}
	}
}

// checkTimestamps exercises production precision, nullable legacy fields, and UTC instant round trips.
func checkTimestamps(t *testing.T, db *gorm.DB, first, other *gormsession.Store, precision time.Duration) {
	t.Helper()
	ctx := context.Background()
	row, token, err := first.Create(ctx, 42, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := other.Active(ctx, row.ID)
	if err != nil {
		t.Fatal(err)
	}
	checkTime(t, persisted.CreatedAt, row.CreatedAt, precision)
	checkTime(t, persisted.ExpiresAt, row.ExpiresAt, precision)
	if persisted.LastSeenAt == nil || persisted.RefreshRotatedAt != nil || persisted.RevokedAt != nil {
		t.Fatal("unexpected nullable timestamps")
	}
	checkTime(t, *persisted.LastSeenAt, *row.LastSeenAt, precision)
	// Aligned seconds avoid losing precision when MySQL stores TIMESTAMP without fractional digits.
	legacy := time.Now().UTC().Truncate(time.Second).Add(-time.Minute).In(time.FixedZone("offset", 5*60*60+30*60))
	if err := db.Model(&row).Updates(map[string]any{"created_at": legacy.UTC(), "last_seen_at": nil}).Error; err != nil {
		t.Fatal(err)
	}
	persisted, err = other.Active(ctx, row.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !persisted.CreatedAt.Equal(legacy) || persisted.LastSeenAt != nil {
		t.Fatal("legacy timestamp instant or NULL changed")
	}
	if _, err := other.Renew(ctx, token, time.Hour, gormsession.Client{}); err != nil {
		t.Fatal(err)
	}
	persisted, err = first.Active(ctx, row.ID)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.LastSeenAt == nil || persisted.RefreshRotatedAt != nil {
		t.Fatal("renew did not preserve rotation state")
	}
}

// checkTime allows only the precision loss of the unchanged production column type.
func checkTime(t *testing.T, got, want time.Time, precision time.Duration) {
	t.Helper()
	delta := got.Sub(want)
	if delta < 0 {
		delta = -delta
	}
	if delta >= precision {
		t.Errorf("timestamp got %s, want %s within %s", got, want, precision)
	}
}

// checkPrecisionMigration proves that widening MySQL timestamps preserves a legacy refresh credential.
func checkPrecisionMigration(t *testing.T, db *gorm.DB, first, other *gormsession.Store) {
	t.Helper()
	ctx := context.Background()
	row, token, err := first.Create(ctx, 42, time.Hour, gormsession.Client{})
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".sql", ".down.sql"} {
		statement, err := os.ReadFile("../../authgorm/migrations/000003_session_precision.mysql" + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Exec(string(statement)).Error; err != nil {
			t.Fatal(err)
		}
		seen, err := other.Active(ctx, row.ID)
		if err != nil || seen.UserID != row.UserID || !token.Matches(seen.RefreshTokenHash) {
			t.Fatalf("legacy session lost across migration %s: %v", suffix, err)
		}
		if suffix == ".sql" {
			activity := time.Now().UTC().Truncate(time.Second).Add(123456 * time.Microsecond)
			if err := db.Model(&row).Update("last_seen_at", activity).Error; err != nil {
				t.Fatal(err)
			}
			reloaded, err := first.Active(ctx, row.ID)
			if err != nil || reloaded.LastSeenAt == nil || !reloaded.LastSeenAt.Equal(activity) {
				t.Fatalf("microsecond activity lost: %v, error = %v", reloaded.LastSeenAt, err)
			}
		}
	}
}

// checkBrowserMigration retains the original browser credential through a real DDL upgrade
// and races the same request across two server-backed connection pools.
func checkBrowserMigration(t *testing.T, dialect string, db, peer *gorm.DB, legacy *gormsession.Store) {
	t.Helper()
	ctx := context.Background()
	client := gormsession.Client{UserAgent: "browser", IPAddress: "127.0.0.1"}
	row, original, err := legacy.Create(ctx, 42, time.Hour, client)
	if err != nil {
		t.Fatal(err)
	}
	if dialect == "mysql" {
		sql, err := os.ReadFile("../../authgorm/migrations/000003_session_precision.mysql.sql")
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Exec(string(sql)).Error; err != nil {
			t.Fatal(err)
		}
	}
	sql, err := os.ReadFile("../../authgorm/migrations/000004_browser_sessions." + dialect + ".sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range strings.Split(string(sql), ";") {
		if strings.TrimSpace(statement) != "" {
			if err := db.Exec(statement).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	first := gormsession.NewBrowser(func() (*gorm.DB, error) { return db, nil }, time.Minute)
	second := gormsession.NewBrowser(func() (*gorm.DB, error) { return peer, nil }, time.Minute)
	type attempt struct {
		recovery gormsession.BrowserRecovery
		err      error
	}
	results := make(chan attempt, 2)
	start := make(chan struct{})
	for _, store := range []*gormsession.BrowserStore{first, second} {
		go func(store *gormsession.BrowserStore) {
			<-start
			recovery, err := store.Recover(ctx, 42, original, time.Hour, client, false)
			results <- attempt{recovery, err}
		}(store)
	}
	close(start)
	var winner session.RefreshToken
	predecessors := 0
	for i := 0; i < 2; i++ {
		outcome := <-results
		if outcome.err != nil || outcome.recovery.Record.ID != row.ID {
			t.Fatalf("recover migrated session: %v", outcome.err)
		}
		if outcome.recovery.Predecessor {
			predecessors++
			if outcome.recovery.Refresh.SessionID() != "" {
				t.Fatal("predecessor wrote a refresh cookie")
			}
		} else {
			winner = outcome.recovery.Refresh
		}
	}
	if predecessors != 1 || winner.SessionID() != row.ID || winner.Digest() == original.Digest() {
		t.Fatal("migration did not produce one committed successor")
	}
	if _, _, err := first.Rotate(ctx, original, time.Hour, client); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("explicit refresh accepted stale credential: %v", err)
	}
	otherClient := gormsession.Client{UserAgent: "different", IPAddress: client.IPAddress}
	if _, err := second.Recover(ctx, 42, original, time.Hour, otherClient, true); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("different client reused grace: %v", err)
	}
	next, _, err := second.Rotate(ctx, winner, time.Hour, client)
	if err != nil || next.SessionID() != row.ID {
		t.Fatalf("peer did not rotate committed successor: %v", err)
	}
	if _, err := first.Recover(ctx, 42, original, time.Hour, client, true); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("older predecessor admitted: %v", err)
	}
	if err := legacy.Revoke(ctx, 42, row.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Recover(ctx, 42, next, time.Hour, client, true); !errors.Is(err, gormsession.ErrInactive) {
		t.Fatalf("revocation lost across pools: %v", err)
	}
}
