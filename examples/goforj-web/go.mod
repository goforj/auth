module github.com/goforj/auth/examples/goforj-web

go 1.26.0

require (
	github.com/goforj/auth v0.0.0
	github.com/goforj/auth/authgorm v0.0.0
	github.com/goforj/web v0.8.0
	github.com/labstack/echo/v5 v5.4.7
	gorm.io/driver/sqlite v1.6.0
	gorm.io/gorm v1.31.2
)

require (
	github.com/coreos/go-oidc/v3 v3.22.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.8 // indirect
	github.com/goforj/auth/session/gormsession v0.0.0 // indirect
	github.com/golang-jwt/jwt/v5 v5.4.0 // indirect
	github.com/gorilla/websocket v1.5.4-0.20240701034025-d67f41855da4 // indirect
	github.com/jinzhu/inflection v1.0.0 // indirect
	github.com/jinzhu/now v1.1.5 // indirect
	github.com/mattn/go-sqlite3 v1.14.22 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace (
	github.com/goforj/auth => ../..
	github.com/goforj/auth/authgorm => ../../authgorm
	github.com/goforj/auth/session/gormsession => ../../session/gormsession
)
