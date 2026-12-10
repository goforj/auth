package authweb

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestOAuthFormPostEntropyFailureWritesNothing rejects an unavailable nonce source without predictable fallback or partial output.
func TestOAuthFormPostEntropyFailureWritesNothing(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/callback", nil)
	response := httptest.NewRecorder()
	continued, err := continueOAuthFormPost(response, request, "/callback", "private-state", "private-code", strings.NewReader(""))
	if continued || !errors.Is(err, ErrOAuthFormPostUnavailable) || response.Body.Len() != 0 || len(response.Header()) != 0 {
		t.Fatal("entropy failure published continuation data")
	}
}
