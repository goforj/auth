package session_test

import (
	"fmt"

	"github.com/goforj/auth/session"
)

// ExampleRefreshToken demonstrates the separate values held by the browser and its session row.
func ExampleRefreshToken() {
	token, err := session.NewRefreshToken("session-42")
	if err != nil {
		fmt.Println(err)
		return
	}
	storedDigest := token.Digest()
	presented, err := session.ParseRefreshToken(token.Encode())
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(presented.SessionID(), presented.Matches(storedDigest))
	// Output: session-42 true
}
