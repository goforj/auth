package authweb

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

// JSON uses a standard HTTP request for the browser JSON API. Its request
// binder accepts one application/json value of up to 1 MiB. A router can
// provide its own Exchange to retain its configured serializers and limits.
func JSON(w http.ResponseWriter, r *http.Request) Exchange {
	return jsonExchange{w, r}
}

// jsonExchange retains the original request so cancellation reaches storage and delivery.
type jsonExchange struct {
	writer  http.ResponseWriter
	request *http.Request
}

// ResponseWriter keeps cookie and JSON writes on the same response.
func (r jsonExchange) ResponseWriter() http.ResponseWriter { return r.writer }

// Context returns the caller's request-scoped context.
func (r jsonExchange) Context() context.Context { return r.request.Context() }

// Bind enforces the browser API's media type, size limit, and single-value boundary.
func (r jsonExchange) Bind(target any) error {
	media, _, err := mime.ParseMediaType(r.request.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return errors.New("authweb: expected application/json")
	}
	reader := http.MaxBytesReader(r.writer, r.request.Body, 1<<20)
	decoder := json.NewDecoder(reader)
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("authweb: expected one JSON value")
	}
	return nil
}

// JSON sends the endpoint's status and public response using the standard encoder.
func (r jsonExchange) JSON(status int, payload any) error {
	r.writer.Header().Set("Content-Type", "application/json")
	r.writer.Header().Set("Cache-Control", "no-store")
	r.writer.WriteHeader(status)
	return json.NewEncoder(r.writer).Encode(payload)
}
