module github.com/goforj/auth/oauthflow/oauthsql

go 1.25.0

require (
	github.com/goforj/auth v0.0.0-20261212064147-95e9d66b67d7
	github.com/goforj/auth/authsql v0.0.0-20261212064147-95e9d66b67d7
)

require (
	github.com/coreos/go-oidc/v3 v3.22.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.8 // indirect
	github.com/golang-jwt/jwt/v5 v5.4.0 // indirect
	golang.org/x/crypto v0.33.0 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
)

replace (
	github.com/goforj/auth => ../..
	github.com/goforj/auth/authsql => ../../authsql
)
