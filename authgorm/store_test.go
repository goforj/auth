package authgorm_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/goforj/auth"
	"github.com/goforj/auth/authgorm"
	"github.com/goforj/auth/session"
	"gorm.io/gorm"
)

// directoryOverride keeps all stock operations except the returned profile and eligibility.
type directoryOverride struct {
	auth.Accounts
	lookup func(bool, auth.SessionOwner) (auth.SessionOwner, error)
}

// SessionOwner lets the test simulate invalid bindings and directory outages.
func (d directoryOverride) SessionOwner(ctx context.Context, id int64, lock bool) (auth.SessionOwner, error) {
	owner, err := d.Accounts.SessionOwner(ctx, id, lock)
	if err != nil {
		return auth.SessionOwner{}, err
	}
	return d.lookup(lock, owner)
}

// TestDirectoryOverride checks that only writes request a lock and storage errors stay observable.
func TestDirectoryOverride(t *testing.T) {
	db, input := loginDB(t)
	for _, file := range []string{"000004_browser_sessions", "000005_session_lifetime"} {
		migration, err := os.ReadFile("migrations/" + file + ".sqlite.sql")
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Exec(string(migration)).Error; err != nil {
			t.Fatal(err)
		}
	}
	key, err := session.NewAccessTokens([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("PRAGMA journal_mode=WAL").Error; err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := pool.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if _, err := peer.ExecContext(t.Context(), "PRAGMA busy_timeout=0"); err != nil {
		t.Fatal(err)
	}
	outage := errors.New("unavailable")
	var locks []bool
	mode := ""
	store := authgorm.New(db).WithAccounts(func(tx *gorm.DB) auth.Accounts {
		return directoryOverride{authgorm.DefaultAccounts(tx), func(lock bool, o auth.SessionOwner) (auth.SessionOwner, error) {
			locks = append(locks, lock)
			switch mode {
			case "concurrent activity":
				if lock {
					_, err := peer.ExecContext(t.Context(), "UPDATE users SET last_seen_at=CURRENT_TIMESTAMP WHERE id=?", o.ID)
					if err == nil || err.Error() != "database is locked" {
						t.Fatalf("expected SQLite writer reservation, got %v", err)
					}
				}
			case "outage":
				return auth.SessionOwner{}, outage
			case "wrong id":
				o.ID++
			case "rename":
				o.Username = "renamed"
			case "write outage":
				if lock {
					return auth.SessionOwner{}, outage
				}
			}
			return o, nil
		}}
	})
	b := auth.NewBrowser(store, key).WithIdleTimeout(time.Hour)
	ctx := t.Context()
	client := session.Client{}
	_, pair, err := b.Login(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Authenticate(ctx, pair.AccessToken, "", client); err != nil {
		t.Fatal(err)
	}
	mode = "concurrent activity"
	rotated, err := b.Refresh(ctx, pair.RefreshToken, client)
	if err != nil {
		t.Fatal(err)
	}
	if len(locks) != 4 || !locks[0] || locks[1] || locks[2] || !locks[3] {
		t.Fatalf("lock requests %v", locks)
	}
	for _, tc := range []struct {
		mode           string
		login, refresh error
	}{
		{"wrong id", auth.ErrInvalidCredentials, auth.ErrBrowserUnauthorized},
		{"outage", outage, outage},
		{"write outage", outage, outage},
		{"rename", auth.ErrInvalidCredentials, nil},
	} {
		mode = tc.mode
		if _, _, err := b.Login(ctx, input); !errors.Is(err, tc.login) {
			t.Fatalf("%s login: %v", mode, err)
		}
		if tc.refresh != nil {
			if _, err := b.Refresh(ctx, rotated.IssuedTokens().RefreshToken, client); !errors.Is(err, tc.refresh) {
				t.Fatalf("%s refresh: %v", mode, err)
			}
		}
	}
	mode = ""
	if err := db.Exec("UPDATE users SET active=false").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := b.Authenticate(ctx, pair.AccessToken, "", client); !errors.Is(err, auth.ErrBrowserUnauthorized) {
		t.Fatalf("inactive: %v", err)
	}
}
