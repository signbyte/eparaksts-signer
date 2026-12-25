package routes

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/redis/go-redis/v9"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"

	"github.com/gmb-lib/go-eidas-audit/v2/eidas"
	"github.com/gmb-lib/go-platform-kit/broker"
	"github.com/gmb-lib/go-sec-events/secevents"

	api "github.com/signbyte/eparaksts-signer"
	"github.com/signbyte/eparaksts-signer/audit"
	"github.com/signbyte/eparaksts-signer/internal/redistest"
	"github.com/signbyte/eparaksts-signer/job"
)

// appliedCount is an evidence transport that counts signing.applied. Like the
// broker's, it publishes whatever became of the request's context.
type appliedCount struct{ n atomic.Int32 }

func (c *appliedCount) Publish(_ context.Context, _, _ string, payload []byte) error {
	if strings.Contains(string(payload), "signing.applied") {
		c.n.Add(1)
	}

	return nil
}

// finishedJob builds the service over a stand-in Redis holding one finished job
// whose end has not been recorded.
func finishedJob(t *testing.T) (*api.App, *redistest.Server, *appliedCount) {
	t.Helper()

	server := redistest.Start(t)
	api.TestApp(t) // sets the environment of a test service
	t.Setenv("REDIS_URL", server.URL)
	app, err := api.New(nil, "0.0.0-test")
	qt.Assert(t, qt.IsNil(err))
	app.SetAuthMiddleware(api.TestAuthMiddleware())

	applied := &appliedCount{}
	app.SetAudit(audit.New(
		eidas.New(broker.NewPublisher(applied, "eparaksts-signer"), "audit.signing", eidas.Options{}),
		secevents.NewEmitter(secevents.NewLogSink()), nil, nil, zap.NewNop()))
	qt.Assert(t, qt.IsNil(Init(app)))

	qt.Assert(t, qt.IsNil(app.Orchestrator().Store().Save(context.Background(), &job.Job{
		JobID: "j1", Flow: job.FlowWebEID, State: job.StateReady, Caller: "svc:test-client",
		Documents: []job.Document{{DocumentID: "d1", State: job.DocReady, Format: job.FormatPAdES}},
	})))

	return app, server, applied
}

const statusPath = "/api/v1/signatures/j1/status"

// Two status reads of one finished job, both having read it before either has
// recorded its end, write the evidence once.
func TestTwoStatusReadsAtOnceWriteTheEvidenceOnce(t *testing.T) {
	app, server, applied := finishedJob(t)
	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	defer ta.Stop()

	arrived, release := server.Hold("job:j1")
	defer release()

	tc := ta.TestClient()
	statuses := make(chan int, 2)
	for range cap(statuses) {
		go func() {
			resp, err := tc.Get(statusPath, tc.WithHeader("X-Test-Scopes", "signatures:read"))
			if err != nil {
				statuses <- 0

				return
			}
			statuses <- resp.StatusCode()
			fasthttp.ReleaseResponse(resp)
		}()
	}
	for range cap(statuses) {
		<-arrived
	}
	release()
	for range cap(statuses) {
		qt.Check(t, qt.Equals(<-statuses, fasthttp.StatusOK))
	}

	qt.Check(t, qt.Equals(applied.n.Load(), 1))
}

// When the claim cannot be made the evidence is written all the same.
func TestEvidenceIsWrittenWhenTheClaimFails(t *testing.T) {
	app, server, applied := finishedJob(t)
	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	defer ta.Stop()

	server.Refuse("final:")
	tc := ta.TestClient()
	resp, err := tc.Get(statusPath, tc.WithHeader("X-Test-Scopes", "signatures:read"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
	fasthttp.ReleaseResponse(resp)

	qt.Check(t, qt.Equals(applied.n.Load(), 1))
}

func dials(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()

	return true
}

func waitFor(t *testing.T, done func() bool) {
	t.Helper()

	for end := time.Now().Add(10 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
		qt.Assert(t, qt.IsTrue(time.Now().Before(end)), qt.Commentf("timed out"))
	}
}

// storedJob reads a job with a store of the test's own.
func storedJob(t *testing.T, server *redistest.Server, id string) *job.Job {
	t.Helper()

	options, err := redis.ParseURL(server.URL)
	qt.Assert(t, qt.IsNil(err))
	client := redis.NewClient(options)
	t.Cleanup(func() { _ = client.Close() })
	j, err := job.New(client, time.Minute).Load(context.Background(), id)
	qt.Assert(t, qt.IsNil(err))

	return j
}

// A status read still being served when the service is stopped keeps its job
// store: it claims the evidence, writes it once and saves that it did.
func TestStopKeepsTheJobStoreForAStatusReadInFlight(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	qt.Assert(t, qt.IsNil(err))
	addr := l.Addr().String()
	qt.Assert(t, qt.IsNil(l.Close()))
	t.Setenv("SERVER_URLS", "http://"+addr)

	app, server, applied := finishedJob(t)
	arrived, release := server.Hold("job:j1")
	defer release()

	started := make(chan error, 1)
	go func() { started <- app.Start() }()
	waitFor(t, func() bool { return dials(addr) })

	answered := make(chan int, 1)
	go func() {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+statusPath, nil)
		if err != nil {
			answered <- 0

			return
		}
		req.Header.Set("X-Test-Scopes", "signatures:read")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			answered <- 0

			return
		}
		_ = resp.Body.Close()
		answered <- resp.StatusCode
	}()
	<-arrived

	stopped := make(chan struct{})
	go func() {
		app.Stop()
		close(stopped)
	}()
	// The stop is under way once no new connection is taken.
	waitFor(t, func() bool { return !dials(addr) })
	release()

	qt.Check(t, qt.Equals(<-answered, http.StatusOK))
	<-stopped
	qt.Check(t, qt.IsNil(<-started))
	qt.Check(t, qt.Equals(applied.n.Load(), 1))

	// Read by a client of the test's own: the service's is closed.
	j := storedJob(t, server, "j1")
	qt.Check(t, qt.IsTrue(j.AuditFinalEmitted))
}
