package entrust

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"azugo.io/azugo"

	"github.com/signbyte/eparaksts-signer/internal/outbound/outboundtest"
)

// A call made during a request hands net/http nothing of the pooled request.
func TestCallsKeepNothingOfTheRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)

	tr := &outboundtest.Transport{Base: http.DefaultTransport}
	c := New(Config{BaseURL: srv.URL}, nil)
	c.httpc = &http.Client{Transport: tr}

	outboundtest.Check(t, tr, func(ctx *azugo.Context) {
		if err := c.postForm(ctx, srv.URL, nil, "", nil); err != nil {
			t.Error(err)
		}
		if err := c.getJSON(ctx, srv.URL, "token", nil); err != nil {
			t.Error(err)
		}
	})
}
