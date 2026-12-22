package authapp_test

import (
	"database/sql"
	"fmt"

	"github.com/rs/zerolog"
	"goforj.dev/cache"
	"goforj.dev/orm"
	_ "modernc.org/sqlite"

	"github.com/goforj/auth/authapp"
)

// ExampleOAuthProviders_With shows how an App selects a subset of providers.
func ExampleOAuthProviders_With() {
	providers := (&authapp.OAuthProviders{}).
		With(authapp.NewGoogleProvider()).
		With(authapp.NewGitHubProvider())
	fmt.Println(providers.Names())
	// Output: [github google]
}

// exampleLogger keeps this wiring example independent of an application logger.
type exampleLogger struct{}

// GetWriter discards output during the example.
func (exampleLogger) GetWriter() zerolog.Logger { return zerolog.Nop() }

// ExampleNew mounts local sign-in routes without configuring OAuth.
func ExampleNew() {
	pool, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		panic(err)
	}
	defer pool.Close()

	logger := exampleLogger{}
	service := authapp.New(authapp.Config{
		DB:       orm.Open(pool, orm.Config{Dialect: orm.SQLite}),
		Cache:    cache.NewMemory(),
		Delivery: authapp.NewLogDelivery(logger),
		Logger:   logger,
		Options:  authapp.Options{Dialect: orm.SQLite},
	})
	fmt.Println(len(authapp.NewController(service).Routes()), "local routes")
	// Output: 14 local routes
}
