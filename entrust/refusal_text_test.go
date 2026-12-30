package entrust

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
	"go.uber.org/zap"
)

// The error of a refused call is what is logged and stored: of the provider's
// body it holds 512 printable bytes and no token.
func TestRefusalErrorIsKeptShort(t *testing.T) {
	const token = "0f3a9c5e7b1d4f6a8c2e0b9d7f5a3c1e8b6d4f2a0c9e7b5d"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"refused`+"\x1b[2J "+token+" "+strings.Repeat("x ", 1<<19)+`"}`)
	}))
	t.Cleanup(srv.Close)

	c := New(Config{BaseURL: srv.URL, RedirectURI: "https://signer.example/callback"}, zap.NewNop())
	_, err := c.IntrospectToken(context.Background())

	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.StringContains(err.Error(), "invalid_grant"))
	qt.Check(t, qt.IsFalse(strings.Contains(err.Error(), token)), qt.Commentf("%.200s", err.Error()))
	qt.Check(t, qt.IsFalse(strings.Contains(err.Error(), "\x1b")))
	qt.Check(t, qt.IsTrue(len(err.Error()) < 700), qt.Commentf("%d bytes", len(err.Error())))
}
