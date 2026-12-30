package signapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

const echoed = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJzb21lYm9keSJ9.c2lnbmF0dXJlMTIzNDU2Nzg5MA"

// answering is a client over a provider that answers status and body, with every
// line it logs, debug lines included.
func answering(t *testing.T, status int, body string) (*Client, *observer.ObservedLogs) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	core, logs := observer.New(zapcore.DebugLevel)

	return New(srv.URL, func(context.Context) (string, error) { return testToken, nil }, zap.New(core)), logs
}

func logged(t *testing.T, logs *observer.ObservedLogs) string {
	t.Helper()
	var out strings.Builder
	for _, e := range logs.All() {
		fields, err := json.Marshal(e.ContextMap())
		qt.Assert(t, qt.IsNil(err))
		out.WriteString(e.Message + " " + string(fields) + "\n")
	}

	return out.String()
}

// A 5xx on a validation is an error that is logged: it holds no token and little
// of the body.
func TestValidationServerErrorIsKeptShort(t *testing.T) {
	c, logs := answering(t, http.StatusInternalServerError, `{"message":"failed for `+echoed+`"}`)

	_, _, err := c.Validate(context.Background(), "corr", "s1", "d1")

	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.StringContains(err.Error(), "failed for"))
	qt.Check(t, qt.IsFalse(strings.Contains(err.Error(), "eyJ")), qt.Commentf("%s", err.Error()))
	qt.Check(t, qt.StringContains(logged(t, logs), "failed for"))
	qt.Check(t, qt.IsFalse(strings.Contains(logged(t, logs), "eyJ")), qt.Commentf("%.600s", logged(t, logs)))
}

// A refused validation's body goes on to the caller as the JSON it is, with what
// its strings say cut and cleared.
func TestRefusedValidationBodyIsPassedOnCleared(t *testing.T) {
	long := strings.Repeat("x ", 1<<19)
	c, logs := answering(t, http.StatusBadRequest,
		`{"error":{"message":"refused `+echoed+` `+long+`","code":"signing:finalizeSigning"},"list":["`+echoed+`",12345678901234567890,true,null]}`)

	status, body, err := c.Validate(context.Background(), "corr", "s1", "d1")

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(status, http.StatusBadRequest))
	qt.Check(t, qt.IsFalse(strings.Contains(string(body), "eyJ")), qt.Commentf("%.300s", body))
	qt.Check(t, qt.IsTrue(len(body) < 1<<10), qt.Commentf("%d bytes", len(body)))
	var got struct {
		Error struct{ Message, Code string }
		List  []any
	}
	qt.Assert(t, qt.IsNil(json.Unmarshal(body, &got)))
	qt.Check(t, qt.StringContains(got.Error.Message, "refused"))
	qt.Check(t, qt.Equals(got.Error.Code, "signing:finalizeSigning"))
	qt.Check(t, qt.HasLen(got.List, 4))
	// A number keeps its digits.
	qt.Check(t, qt.StringContains(string(body), "12345678901234567890"))
	qt.Check(t, qt.IsFalse(strings.Contains(logged(t, logs), "eyJ")))
}

// A refusal that is no JSON goes on as cleared text.
func TestRefusedValidationTextIsPassedOnCleared(t *testing.T) {
	c, _ := answering(t, http.StatusBadRequest, "refused "+echoed)

	_, body, err := c.Validate(context.Background(), "corr", "s1", "d1")

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(string(body), "refused [removed]"))
}
