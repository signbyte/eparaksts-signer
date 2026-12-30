package eparakstssigner

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-authbyte/authclient"
	"github.com/gmb-lib/go-gdpr-audit/gdpr"
	"github.com/gmb-lib/go-platform-kit/broker"
)

// recordFromARequest records one access from inside a request, as a handler does,
// against an access audit that answers with sink. It answers how long the record
// took and what it returned. The record is a privileged one, which is never put
// aside for later: what the post met is what comes back.
func recordFromARequest(t *testing.T, limit time.Duration, sink http.HandlerFunc) (time.Duration, error) {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"service-token","token_type":"DPoP","expires_in":300}`))

			return
		}
		sink(w, r)
	}))
	t.Cleanup(srv.Close)

	ac, err := authclient.New(&authclient.Configuration{IssuerURL: srv.URL, ServiceClientID: "svc", ServiceClientSecret: "s"})
	qt.Assert(t, qt.IsNil(err))
	gc, err := gdpr.New(gdpr.Configuration{
		Endpoint: srv.URL, Audience: "svc:access-audit", Scope: "access-audit:write", Timeout: limit,
		OutboxCapacity: 1, RetryBackoff: time.Second,
	}, newAccessAuditPoster(ac, srv.URL, "svc:access-audit", "access-audit:write"), gdpr.Options{})
	qt.Assert(t, qt.IsNil(err))

	app := TestApp(t)
	var (
		took     time.Duration
		recorded error
	)
	app.Get("/record", func(ctx *azugo.Context) {
		started := time.Now()
		recorded = gc.RecordPrivileged(ctx, gdpr.EventDocumentAccess, gdpr.Access{
			Actor:        broker.Actor{ID: "person-1", Type: "user"},
			DataSubjects: []string{"person-1"},
			Resource:     broker.Resource{Type: gdpr.ResourceDocument, ID: "doc-1"},
			Operation:    broker.OpRead,
			LawfulBasis:  gdpr.BasisContract,
			Purpose:      gdpr.PurposeSigning,
			Channel:      gdpr.ChannelInteractive,
		})
		took = time.Since(started)
		ctx.StatusCode(fasthttp.StatusNoContent)
	})
	web := azugo.NewTestApp(app.App)
	web.Start(t)
	t.Cleanup(web.Stop)

	tc := web.TestClient()
	resp, err := tc.Get("/record", tc.WithHeader("X-Correlation-ID", "corr-42"))
	qt.Assert(t, qt.IsNil(err))
	fasthttp.ReleaseResponse(resp)

	return took, recorded
}

func TestAccessRecordIsPostedWithTheRequestsCorrelationID(t *testing.T) {
	got := make(chan http.Header, 1)
	_, err := recordFromARequest(t, 5*time.Second, func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Clone()
		w.WriteHeader(http.StatusAccepted)
	})
	qt.Assert(t, qt.IsNil(err))

	h := <-got
	qt.Check(t, qt.Equals(h.Get("X-Correlation-ID"), "corr-42"))
	qt.Check(t, qt.StringContains(h.Get("Authorization"), "service-token"))
}

// An access audit that takes the record and never answers holds the request no
// longer than the record's time limit.
func TestAccessRecordPostHasATimeLimit(t *testing.T) {
	release := make(chan struct{})
	took, err := recordFromARequest(t, 200*time.Millisecond, func(_ http.ResponseWriter, _ *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	})
	close(release)

	qt.Check(t, qt.IsTrue(errors.Is(err, context.DeadlineExceeded)), qt.Commentf("%v", err))
	qt.Check(t, qt.IsTrue(took < 3*time.Second), qt.Commentf("%s", took))
}
