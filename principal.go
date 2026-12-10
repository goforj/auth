package auth

import "context"

// Principal identifies the account and session that authenticated a request.
// Load Project-owned profile data and permissions using AccountID.
type Principal struct {
	AccountID int64
	SessionID string
}

// principalKey prevents collisions with context values owned by an application or another library.
type principalKey struct{}

// WithPrincipal attaches a verified identity after the adapter has checked session and account eligibility.
func WithPrincipal(ctx context.Context, principal Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, principal)
}

// FromContext reads the authenticated identity without a database lookup.
func FromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalKey{}).(Principal)
	if !ok || principal.AccountID <= 0 || principal.SessionID == "" {
		return Principal{}, false
	}
	return principal, true
}
