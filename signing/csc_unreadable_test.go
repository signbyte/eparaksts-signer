package signing

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gmb-lib/go-csc"
	"github.com/go-quicktest/qt"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/signbyte/eparaksts-signer/entrust"
	"github.com/signbyte/eparaksts-signer/internal/outbound/outboundtest"
	"github.com/signbyte/eparaksts-signer/internal/redistest"
	"github.com/signbyte/eparaksts-signer/job"
)

const (
	pageText    = "PAGE-TEXT-OF-THE-PROVIDER"
	leakedToken = "a-token-nobody-may-see"
)

// unreadableAnswers are the answers a provider's success can come with that are
// no answer: a page, nothing, and more than is read. Each carries what must not
// travel on.
var unreadableAnswers = map[string]string{
	"a page":        "<html><body>" + pageText + " " + leakedToken + "</body></html>",
	"an empty body": "",
	"over 8 MiB":    `{"access_token":"` + leakedToken + `","page":"` + pageText + strings.Repeat("x", 8<<20) + `"}`,
}

// cscWithBadAnswer is an orchestrator over the fake provider, whose answer to the
// call ending in path is replaced by body once broken is set.
type cscWithBadAnswer struct {
	o      *Orchestrator
	logs   *observer.ObservedLogs
	broken string
	body   string
	// status, when set, is answered instead of the success status.
	status int
}

func newCSCWithBadAnswer(t *testing.T) *cscWithBadAnswer {
	t.Helper()
	o, fake := newCSCOrchestrator(t)
	c := &cscWithBadAnswer{o: o}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.broken == "" || !strings.HasSuffix(r.URL.Path, c.broken) {
			fake.serve(w, r)

			return
		}
		status := http.StatusOK
		if c.broken == "pushed_authorize" {
			status = http.StatusCreated
		}
		if c.status != 0 {
			status = c.status
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", strconv.Itoa(len(c.body)))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, c.body)
	}))
	t.Cleanup(srv.Close)

	options, err := redis.ParseURL(redistest.Start(t).URL)
	qt.Assert(t, qt.IsNil(err))
	rdb := redis.NewClient(options)
	t.Cleanup(func() { _ = rdb.Close() })

	core, logs := observer.New(zapcore.DebugLevel)
	c.logs = logs
	o.log = zap.New(core)
	o.jobs = job.New(rdb, time.Hour)
	o.entrust = entrust.New(entrust.Config{
		CSCBaseURL: srv.URL, CSCClientID: "app", CSCClientSecret: "s",
		RedirectURI: "https://signer.example/sign/eparaksts/callback",
	}, zap.New(core))
	o.flows = map[job.Flow]Flow{job.FlowCSCEidScan: scanFlow(o)}

	return c
}

// written is everything the service said about the job: its log lines and the
// job record itself.
func (c *cscWithBadAnswer) written(t *testing.T, j *job.Job) string {
	t.Helper()
	var out strings.Builder
	for _, e := range c.logs.All() {
		fields, err := json.Marshal(e.ContextMap())
		qt.Assert(t, qt.IsNil(err))
		out.WriteString(e.Message + " " + string(fields) + "\n")
	}
	record, err := json.Marshal(j)
	qt.Assert(t, qt.IsNil(err))
	out.Write(record)

	return out.String()
}

// said is what the log says about an unreadable answer to call.
func said(answer, call string) string {
	switch {
	case answer == "an empty body" && call == "oauth2/token":
		return csc.ErrNoAccessToken.Error()
	case answer == "an empty body" && call == "signatures/signHash":
		return csc.ErrSignatureCount.Error()
	default:
		return "answered HTTP 200"
	}
}

// assertFailedUnsigned is a job that ended failed, with nothing signed, logged in
// the logged words and with nothing of the answer anywhere. They are the status the
// provider answered with; for an empty token or signature answer the client library
// names what is missing instead.
func (c *cscWithBadAnswer) assertFailedUnsigned(t *testing.T, logged string) {
	t.Helper()
	j, err := c.o.jobs.Load(t.Context(), "j1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(j.State, job.StateFailed))
	qt.Check(t, qt.Equals(j.Documents[0].SignatureValue, ""))
	qt.Assert(t, qt.IsNotNil(j.Documents[0].Error))
	qt.Check(t, qt.IsFalse(j.Documents[0].Error.Public))

	all := c.written(t, j)
	qt.Check(t, qt.StringContains(all, logged))
	qt.Check(t, qt.IsFalse(strings.Contains(all, pageText)), qt.Commentf("the answer's text: %.600s", all))
	qt.Check(t, qt.IsFalse(strings.Contains(all, leakedToken)), qt.Commentf("the token: %.600s", all))
}

// callback runs one browser return of the job.
func (c *cscWithBadAnswer) callback(t *testing.T, j *job.Job, code string) {
	t.Helper()
	ctx := outboundtest.Open(t)
	qt.Assert(t, qt.IsNil(c.o.jobs.Save(ctx, j)))
	_, _, err := c.o.Callback(ctx, j.OAuthState, code, false)
	qt.Assert(t, qt.IsNil(err))
}

func (c *cscWithBadAnswer) started(t *testing.T) *job.Job {
	t.Helper()
	j := cscJob()
	j.State = job.StateAwaitingAuthorization
	_, err := scanFlow(c.o).BeginAuthorization(outboundtest.Open(t), j)
	qt.Assert(t, qt.IsNil(err))

	return j
}

// The first authorization cannot be pushed: the error, which is what is logged,
// carries the status and nothing of the answer.
func TestCSCUnreadableAnswerToThePushedAuthorization(t *testing.T) {
	for name, body := range unreadableAnswers {
		t.Run(name, func(t *testing.T) {
			c := newCSCWithBadAnswer(t)
			c.broken, c.body = "pushed_authorize", body
			url, err := scanFlow(c.o).BeginAuthorization(outboundtest.Open(t), cscJob())
			qt.Assert(t, qt.IsNotNil(err))
			qt.Check(t, qt.Equals(url, ""))
			qt.Check(t, qt.StringContains(err.Error(), "answered HTTP 201"))
			qt.Check(t, qt.IsFalse(strings.Contains(err.Error(), pageText)))
			qt.Check(t, qt.IsFalse(strings.Contains(err.Error(), leakedToken)))
		})
	}
}

// The calls behind the first browser return: the token of either authorization
// and the credential's description.
func TestCSCUnreadableAnswerAtACallbackSignsNothing(t *testing.T) {
	for _, call := range []string{"oauth2/token", "credentials/info"} {
		for name, body := range unreadableAnswers {
			t.Run(call+", "+name, func(t *testing.T) {
				c := newCSCWithBadAnswer(t)
				j := c.started(t)
				c.broken, c.body = call, body
				c.callback(t, j, "registration")
				c.assertFailedUnsigned(t, said(name, call))
			})
		}
	}
	for name, body := range unreadableAnswers {
		t.Run("the signing token, "+name, func(t *testing.T) {
			c := newCSCWithBadAnswer(t)
			j := c.started(t)
			c.callback(t, j, "registration")
			j, err := c.o.jobs.Load(t.Context(), "j1")
			qt.Assert(t, qt.IsNil(err))
			c.broken, c.body = "oauth2/token", body
			c.callback(t, j, "signing")
			c.assertFailedUnsigned(t, said(name, "oauth2/token"))
		})
	}
}

func TestCSCUnreadableAnswerToSignHashSignsNothing(t *testing.T) {
	for name, body := range unreadableAnswers {
		t.Run(name, func(t *testing.T) {
			c := newCSCWithBadAnswer(t)
			j := c.started(t)
			c.callback(t, j, "registration")
			j, err := c.o.jobs.Load(t.Context(), "j1")
			qt.Assert(t, qt.IsNil(err))
			c.callback(t, j, "signing")
			c.broken, c.body = "signatures/signHash", body

			c.o.RunJob(t.Context(), "j1")

			c.assertFailedUnsigned(t, said(name, "signatures/signHash"))
			j, err = c.o.jobs.Load(t.Context(), "j1")
			qt.Assert(t, qt.IsNil(err))
			qt.Check(t, qt.Equals(j.SigningToken, ""))
		})
	}
}

// The error of an answer too long to read keeps no part of a token answer.
func TestCSCTokenAnswerIsNotKeptByTheError(t *testing.T) {
	for name, body := range unreadableAnswers {
		t.Run(name, func(t *testing.T) {
			c := newCSCWithBadAnswer(t)
			c.broken, c.body = "oauth2/token", body
			_, err := c.o.entrust.CSC().Token(t.Context(), "code", c.o.entrust.CSCRedirectURI(), "verifier")
			if name == "an empty body" {
				qt.Check(t, qt.ErrorIs(err, csc.ErrNoAccessToken))

				return
			}
			var answered *csc.Error
			qt.Assert(t, qt.ErrorAs(err, &answered))
			qt.Check(t, qt.HasLen(answered.Body, 0))
		})
	}
}
