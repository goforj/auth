// Package provideraccount supplies the stock account naming rules shared by the adapters.
package provideraccount

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/goforj/auth/oauth"
)

// Names finds an available username and a reserved fallback address when email is absent.
func Names(identity oauth.Identity, exists func(string, bool) (bool, error)) (string, string, error) {
	base := providerUsername(identity)
	username := base
	var taken bool
	var err error
	for attempt := 0; attempt < 1000; attempt++ {
		taken, err = exists(strings.ToLower(username), true)
		if err != nil {
			return "", "", err
		}
		if !taken {
			break
		}
		if attempt == 0 {
			username = base + "_" + normalizeOAuthUsername(identity.Provider)
		} else {
			username = base + "_" + strconv.Itoa(attempt+1)
		}
	}
	if taken {
		return "", "", errors.New("oauth username unavailable")
	}
	email := identity.Email
	if email == "" {
		fallback := providerFallbackEmail(identity)
		local, domain, _ := strings.Cut(fallback, "@")
		email = fallback
		for attempt := 0; attempt < 1000; attempt++ {
			taken, err = exists(strings.ToLower(email), false)
			if err != nil {
				return "", "", err
			}
			if !taken {
				break
			}
			email = local + "_" + strconv.Itoa(attempt+1) + "@" + domain
		}
		if taken {
			return "", "", errors.New("oauth fallback email unavailable")
		}
	}
	return username, email, nil
}

// DisplayName preserves provider display preferences without changing the identity key.
func DisplayName(identity oauth.Identity, username string) string {
	return firstOAuthValue(identity.DisplayName, identity.Username, username)
}

// firstOAuthValue supplies display fallbacks without modifying the provider's identity key.
func firstOAuthValue(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

// providerUsername preserves the generated account's ASCII username normalization and fallback order.
func providerUsername(identity oauth.Identity) string {
	values := []string{identity.Username}
	if local, _, ok := strings.Cut(identity.Email, "@"); ok {
		values = append(values, local)
	}
	values = append(values, identity.DisplayName, identity.Provider+" "+identity.Subject, "user")
	for _, value := range values {
		if normalized := normalizeOAuthUsername(value); normalized != "" {
			return normalized
		}
	}
	return "user"
}

// normalizeOAuthUsername preserves the generated username character and separator rules.
func normalizeOAuthUsername(value string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(value)) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") {
			b.WriteByte('_')
		}
		if b.Len() >= 160 {
			break
		}
	}
	return strings.Trim(b.String(), "_")
}

// providerFallbackEmail retains the reserved .oauth.invalid address convention for provider-only accounts.
func providerFallbackEmail(identity oauth.Identity) string {
	local := normalizeOAuthUsername(identity.Provider + " " + identity.Subject)
	if local == "" {
		local = fmt.Sprintf("user_%s", fmt.Sprintf("%x", sha256.Sum256([]byte(identity.Provider+":"+identity.Subject)))[:16])
	}
	return local + "@" + normalizeOAuthUsername(identity.Provider) + ".oauth.invalid"
}
