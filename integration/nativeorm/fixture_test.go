// Package nativeorm exercises a consumer with no GORM dependency.
package nativeorm

import (
	"database/sql"
	_ "embed"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/go-sql-driver/mysql"
	"github.com/goforj/auth/authorm"
	_ "github.com/jackc/pgx/v5/stdlib"
	"goforj.dev/orm"
	"goforj.dev/sqlite"
)

// schema contains the SQLite tables after the Project and lifetime migrations.
//
//go:embed schema.sql
var schema string

// dialect defaults to a private database per test.
func dialect() orm.Dialect {
	if v := os.Getenv("TRIAL_DIALECT"); v != "" {
		return orm.Dialect(v)
	}
	return orm.SQLite
}

// openFixture accepts server connections only from the disposable server runner.
func openFixture(t *testing.T) *sql.DB {
	t.Helper()
	driver, dsn := sqlite.DriverName, filepath.Join(t.TempDir(), "auth.db")+"?_pragma=busy_timeout(10000)"
	if dialect() != orm.SQLite {
		driver = string(dialect())
		if driver == "postgres" {
			driver = "pgx"
		}
		dsn = os.Getenv("TRIAL_DSN")
		if dsn == "" {
			t.Fatal("missing disposable database")
		}
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if dialect() == orm.SQLite {
		if _, err := db.Exec(schema); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// newStore binds the driver to the same native database used by the Project.
func newStore(pool *sql.DB) *authorm.Store {
	db := orm.Open(pool, orm.Config{Dialect: dialect()})
	return authorm.New(db, dialect())
}
