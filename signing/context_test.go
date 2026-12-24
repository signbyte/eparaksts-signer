package signing

import (
	"net/http"
	"testing"

	"azugo.io/azugo"

	"github.com/signbyte/eparaksts-signer/internal/outbound/outboundtest"
)

// The CSC calls made during a request hand net/http nothing of the pooled request.
func TestCSCCallsKeepNothingOfTheRequest(t *testing.T) {
	o, _ := newCSCOrchestrator(t)

	// The CSC client is built per use on the default transport, so that is where
	// its calls are watched.
	def := http.DefaultTransport
	tr := &outboundtest.Transport{Base: def}
	http.DefaultTransport = tr
	t.Cleanup(func() { http.DefaultTransport = def })

	outboundtest.Check(t, tr, func(ctx *azugo.Context) {
		f, j := scanFlow(o), cscJob()
		if _, err := f.BeginAuthorization(ctx, j); err != nil {
			t.Error(err)

			return
		}
		if _, _, err := f.AdvanceCallback(ctx, j, "registration"); err != nil {
			t.Error(err)
		}
	})
}
