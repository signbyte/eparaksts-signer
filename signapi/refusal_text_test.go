package signapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
)

// The error of a refusal is what is logged and stored: its body is cut to 512
// bytes and holds no token. The message is read from the whole body.
func TestRefusalErrorIsKeptShort(t *testing.T) {
	const token = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJzb21lYm9keSJ9.c2lnbmF0dXJlMTIzNDU2Nzg5MA"
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"message":"refused `+token+` `+strings.Repeat("x ", 1<<19)+`END"}}`)
	})

	_, err := client.Download(context.Background(), "corr", "s1", "f1", false)

	var refusal *APIError
	qt.Assert(t, qt.IsTrue(errors.As(err, &refusal)), qt.Commentf("%.200v", err))
	qt.Check(t, qt.StringContains(err.Error(), "refused"))
	qt.Check(t, qt.IsFalse(strings.Contains(err.Error(), "eyJ")), qt.Commentf("%.200s", err.Error()))
	qt.Check(t, qt.IsTrue(len(refusal.Body) <= 512), qt.Commentf("%d bytes", len(refusal.Body)))
	qt.Check(t, qt.IsTrue(strings.HasSuffix(refusal.Message, "END")))
}
