package authapp_test

import (
	"fmt"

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
