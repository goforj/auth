package auth

import "errors"

// ErrSignupDisabled indicates that the App requires a trusted enrollment workflow for new accounts.
var ErrSignupDisabled = errors.New("signup disabled")

// ErrUsernameTaken indicates that an existing account already owns the requested username.
var ErrUsernameTaken = errors.New("username already in use")

// ErrEmailTaken indicates that an existing account already owns the requested recovery address.
var ErrEmailTaken = errors.New("email already in use")

// ErrBrowserUnauthorized indicates that the presented credentials do not establish an eligible browser session.
var ErrBrowserUnauthorized = errors.New("unauthorized browser session")
