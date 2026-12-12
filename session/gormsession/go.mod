module github.com/goforj/auth/session/gormsession

go 1.25.0

require (
	github.com/goforj/auth v0.0.0-20261212064147-95e9d66b67d7
	gorm.io/driver/sqlite v1.6.0
	gorm.io/gorm v1.31.2
)

require (
	github.com/golang-jwt/jwt/v5 v5.4.0 // indirect
	github.com/jinzhu/inflection v1.0.0 // indirect
	github.com/jinzhu/now v1.1.5 // indirect
	github.com/mattn/go-sqlite3 v1.14.22 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace github.com/goforj/auth => ../..
