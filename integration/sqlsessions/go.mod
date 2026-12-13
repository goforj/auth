module github.com/goforj/auth/integration/sqlsessions

go 1.25.0

require (
	github.com/go-sql-driver/mysql v1.8.1
	github.com/goforj/auth v0.0.0
	github.com/goforj/auth/authgorm v0.0.0
	github.com/goforj/auth/authsql v0.0.0
	github.com/goforj/auth/oauthflow/oauthsql v0.0.0
	github.com/goforj/auth/session/gormsession v0.0.0
	github.com/goforj/auth/session/ormsession v0.0.0
	github.com/mattn/go-sqlite3 v1.14.22
	goforj.dev/orm v0.1.0
	golang.org/x/crypto v0.33.0
	gorm.io/driver/mysql v1.6.0
	gorm.io/driver/postgres v1.6.0
	gorm.io/gorm v1.31.2
)

require (
	filippo.io/edwards25519 v1.1.0 // indirect
	github.com/coreos/go-oidc/v3 v3.22.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.8 // indirect
	github.com/golang-jwt/jwt/v5 v5.4.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/pgx/v5 v5.9.2 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	github.com/jinzhu/inflection v1.0.0 // indirect
	github.com/jinzhu/now v1.1.5 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace (
	github.com/goforj/auth => ../..
	github.com/goforj/auth/authgorm => ../../authgorm
	github.com/goforj/auth/authsql => ../../authsql
	github.com/goforj/auth/oauthflow/oauthsql => ../../oauthflow/oauthsql
	github.com/goforj/auth/session/gormsession => ../../session/gormsession
	github.com/goforj/auth/session/ormsession => ../../session/ormsession
)
