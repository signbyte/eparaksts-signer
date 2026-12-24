package signapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"azugo.io/azugo"
	"go.uber.org/zap"

	"github.com/signbyte/eparaksts-signer/internal/outbound/outboundtest"
)

// A call made during a request hands net/http nothing of the pooled request.
func TestCallsKeepNothingOfTheRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"sessionId":"sess-1"}}`))
	}))
	t.Cleanup(srv.Close)

	tr := &outboundtest.Transport{Base: http.DefaultTransport}
	c := New(srv.URL, func(context.Context) (string, error) { return testToken, nil }, zap.NewNop())
	c.quick = &http.Client{Transport: tr}

	outboundtest.Check(t, tr, func(ctx *azugo.Context) {
		if _, err := c.StartSession(ctx, "corr"); err != nil {
			t.Error(err)
		}
	})
}
