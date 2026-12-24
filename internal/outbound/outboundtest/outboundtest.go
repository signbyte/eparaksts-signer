// Package outboundtest checks what an HTTP transport can still read, after a
// request has ended, from the context a call made during it was given.
package outboundtest

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// Transport keeps the context of every request it carries, as a dialer may.
type Transport struct {
	Base http.RoundTripper

	mu   sync.Mutex
	kept []context.Context
}

// RoundTrip keeps the request's context and sends the request on.
func (t *Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.mu.Lock()
	t.kept = append(t.kept, r.Context())
	t.mu.Unlock()

	return t.Base.RoundTrip(r)
}

func (t *Transport) contexts() []context.Context {
	t.mu.Lock()
	defer t.mu.Unlock()

	return append([]context.Context(nil), t.kept...)
}

// Check runs call inside a request and then serves later requests: no context
// the transport kept may answer with a later request's value.
func Check(t *testing.T, tr *Transport, call func(*azugo.Context)) {
	t.Helper()

	a := azugo.NewTestApp()
	a.Start(t)
	defer a.Stop()

	a.Get("/call", func(ctx *azugo.Context) {
		ctx.Context().SetUserValue("who", "first")
		call(ctx)
		ctx.StatusCode(fasthttp.StatusNoContent)
	})
	seen, handled := 0, 0
	a.Get("/later", func(ctx *azugo.Context) {
		ctx.Context().SetUserValue("who", "later")
		handled++
		for _, kept := range tr.contexts() {
			if kept.Value("who") == "later" {
				seen++
			}
		}
		ctx.StatusCode(fasthttp.StatusNoContent)
	})

	get := func(path string) {
		resp, err := a.TestClient().Get(path)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusNoContent))
		fasthttp.ReleaseResponse(resp)
	}
	get("/call")
	qt.Assert(t, qt.IsTrue(len(tr.contexts()) > 0))
	for range 50 {
		get("/later")
	}

	qt.Check(t, qt.Equals(handled, 50))
	qt.Check(t, qt.Equals(seen, 0))
}

// Open answers the context of a request that stays in its handler until the test
// ends, for code that takes a request context and calls a provider on it.
func Open(t *testing.T) *azugo.Context {
	t.Helper()

	a := azugo.NewTestApp()
	a.Start(t)

	got := make(chan *azugo.Context, 1)
	release := make(chan struct{})
	done := make(chan struct{})
	a.Get("/open", func(ctx *azugo.Context) {
		got <- ctx
		<-release
		ctx.StatusCode(fasthttp.StatusNoContent)
	})

	go func() {
		defer close(done)

		resp, err := a.TestClient().Get("/open")
		if err != nil {
			t.Error(err)

			return
		}
		fasthttp.ReleaseResponse(resp)
	}()
	t.Cleanup(func() {
		close(release)
		<-done
		a.Stop()
	})

	return <-got
}
