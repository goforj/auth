# GoForj application auth

Use `authapp` with Go 1.27 or later when your GoForj App needs account routes, operator commands and email delivery. Keep the migrations, provider selection and route registration in the Project. For an ORM store without web or CLI dependencies, use [ormauth](../ormauth).

## Connect an App

Pass the default database, session cache, mail manager and logger from the same App. The database dialect must match the connection.

```go
service := authapp.New(authapp.Config{
    DB:        db,
    Cache:     sessionCache,
    Providers: authapp.NewOAuthProviders(),
    Delivery:  authapp.NewAuthDelivery(mailManager),
    Logger:    logger,
    Options:   authapp.Options{Dialect: orm.SQLite},
})
api := routes.Group("/api/v1")
controller := authapp.NewController(service)
api.Mount(controller.LocalRoutes())
api.Mount(controller.OAuthRoutes())
api.With(service.RequireAuth).Mount(projectController.Routes())
```

Mount `LocalRoutes()` and `OAuthRoutes()` separately so the API index can see which endpoints the App serves. For local sign-in only, omit both `Providers` and the `OAuthRoutes()` mount. Outside indexed Apps, `controller.Routes()` selects the routes from the provider registry.

In a protected handler, call `auth.FromContext(r.Context())` for the account ID and session ID. Use the account ID to load Project fields and apply authorization rules. To offer just Google, set `Providers` to `(&authapp.OAuthProviders{}).With(authapp.NewGoogleProvider())`. Set `APP_URL` to the public origin for OAuth. Apps that share a database should set distinct `Options.AppID` values and supply their own `Options.CallbackURI` functions.

## Customize the account

Set `Options.CreateAccount` to insert required Project fields in the supplied transaction. Return the inserted numeric account ID. An error rolls back the insert. The callback applies to local registration, operator-created accounts and provider signup. Set `Options.Profile` to replace the protected account response. It receives the public profile and the request context. Keep private fields out of the response.

## Upgrade an existing Project

Apply the session, grant and OAuth binding migrations before switching traffic. Back up the database first. Existing reset and verification links without the new bindings expire during migration. Ask users to request new links. Restart pending OAuth flows. Return the binding cookie from the start request with its callback. Account linking also requires the initiating signed session.

The adapter checks database revocation even when the session cache is warm. A Microsoft username alone leaves the email unverified. Keep the existing signing key and cookie settings when moving an App. Use `NewIsolatedService` only in tests.
