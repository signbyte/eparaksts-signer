package signing

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/go-quicktest/qt"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/signbyte/eparaksts-signer/job"
	"github.com/signbyte/eparaksts-signer/signapi"
)

const tsaRefusal = "HTTP Status: Forbidden - possible test environment signature"

func observed(cfg Config) (*Orchestrator, *observer.ObservedLogs) {
	core, logs := observer.New(zapcore.WarnLevel)

	return &Orchestrator{cfg: cfg, log: zap.New(core)}, logs
}

// TestClassifyUpstream: a SignAPI 4xx becomes a Refusal that keeps its cause,
// while a 5xx, a transport fault or a 4xx that says nothing about the document
// stays as it is (an outage is not a refusal).
func TestClassifyUpstream(t *testing.T) {
	o, logs := observed(Config{})

	cause := &signapi.APIError{Status: 400, Message: "not a PDF"}
	err := o.classifyUpstream(providerArchive, "corr", fmt.Errorf("upload: %w", cause))

	var refusal *Refusal
	qt.Assert(t, qt.ErrorAs(err, &refusal))
	qt.Check(t, qt.Equals(refusal.Code, "err:signing:providerRefused"))
	qt.Check(t, qt.Equals(refusal.Message, "not a PDF"))
	var ae *signapi.APIError
	qt.Check(t, qt.IsTrue(errors.As(err, &ae)))
	qt.Assert(t, qt.HasLen(logs.All(), 1))
	qt.Check(t, qt.Equals(logs.All()[0].Message, "provider refusal is not in the message list"))

	for _, fault := range []error{
		&signapi.APIError{Status: 500, Message: tsaRefusal},
		&signapi.APIError{Status: 503},
		&signapi.APIError{Status: 401, Message: "invalid token"},
		&signapi.APIError{Status: 407},
		&signapi.APIError{Status: 408},
		&signapi.APIError{Status: 425},
		&signapi.APIError{Status: 429, Message: tsaRefusal},
		fmt.Errorf("signapi: POST /x: %w", &url.Error{Op: "Post", URL: "/x", Err: errors.New("connection refused")}),
	} {
		got := o.classifyUpstream(providerFinalize, "corr", fault)
		qt.Check(t, qt.Equals(got, fault)) // not turned into a Refusal
		qt.Check(t, qt.IsTrue(unanswered(got)))
	}
	qt.Check(t, qt.HasLen(logs.All(), 1))
}

// TestClassifyUpstreamMappedIsNotLogged: only an unlisted refusal is logged.
func TestClassifyUpstreamMappedIsNotLogged(t *testing.T) {
	o, logs := observed(Config{})

	err := o.classifyUpstream(providerFinalize, "corr", &signapi.APIError{Status: 400, Message: tsaRefusal})

	var refusal *Refusal
	qt.Assert(t, qt.ErrorAs(err, &refusal))
	qt.Check(t, qt.Equals(refusal.Code, "err:signing:timestampNotAuthorised"))
	qt.Check(t, qt.HasLen(logs.All(), 0))
}

// TestProviderCode covers each way the list is read.
func TestProviderCode(t *testing.T) {
	own := []ProviderMessage{
		{Operation: providerFinalize, Contains: "possible test environment", Code: "err:signing:own"},
		{Operation: providerAny, Contains: "quota", Code: "err:signing:quota"},
		{Operation: providerArchive, Contains: "not a PDF", Code: "err:signing:notAPdf"},
	}
	cases := []struct {
		name      string
		own       []ProviderMessage
		operation string
		message   string
		code      string
		mapped    bool
	}{
		{"built in", nil, providerFinalize, tsaRefusal, CodeTimestampNotAuthorised, true},
		{"built in is for finalize only", nil, providerArchive, tsaRefusal, CodeProviderRefused, false},
		{"the file comes first", own, providerFinalize, tsaRefusal, "err:signing:own", true},
		{"any, on archive", own, providerArchive, "quota exceeded", "err:signing:quota", true},
		{"any, on finalize", own, providerFinalize, "quota exceeded", "err:signing:quota", true},
		{"own operation", own, providerArchive, "it is not a PDF.", "err:signing:notAPdf", true},
		{"another operation", own, providerFinalize, "it is not a PDF.", CodeProviderRefused, false},
		{"unmapped", own, providerArchive, "something else", CodeProviderRefused, false},
		{"no message", own, providerFinalize, "", CodeProviderRefused, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, mapped := providerCode(c.own, c.operation, c.message)
			qt.Check(t, qt.Equals(code, c.code))
			qt.Check(t, qt.Equals(mapped, c.mapped))
		})
	}
}

func messagesFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "messages.yaml")
	qt.Assert(t, qt.IsNil(os.WriteFile(path, []byte(content), 0o600)))

	return path
}

func TestLoadProviderMessages(t *testing.T) {
	list, err := LoadProviderMessages("")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(list, 0))

	list, err = LoadProviderMessages(messagesFile(t, "# nothing yet\n"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.HasLen(list, 0))

	list, err = LoadProviderMessages(messagesFile(t, "- operation: any\n  contains: quota\n  code: err:signing:quota\n"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(list, []ProviderMessage{{Operation: "any", Contains: "quota", Code: "err:signing:quota"}}))

	_, err = LoadProviderMessages(filepath.Join(t.TempDir(), "absent.yaml"))
	qt.Check(t, qt.IsNotNil(err))

	for name, content := range map[string]string{
		"not yaml":          "- operation: [\n",
		"not a list":        "operation: any\n",
		"unknown key":       "- operation: any\n  contain: x\n  code: err:signing:x\n",
		"unknown operation": "- operation: sign\n  contains: x\n  code: err:signing:x\n",
		"empty contains":    "- operation: any\n  contains: \"\"\n  code: err:signing:x\n",
		"not a code":        "- operation: any\n  contains: x\n  code: refused\n",
		"another domain":    "- operation: any\n  contains: x\n  code: err:document:x\n",
		"two documents":     "[]\n---\n[]\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadProviderMessages(messagesFile(t, content))
			qt.Check(t, qt.IsNotNil(err))
		})
	}
}

func TestCleanProviderMessage(t *testing.T) {
	qt.Check(t, qt.Equals(cleanProviderMessage("a\r\nb\tc\x00d\u0085e"), "abcde"))
	qt.Check(t, qt.Equals(cleanProviderMessage(""), ""))

	long := cleanProviderMessage(strings.Repeat("ā", 600))
	qt.Check(t, qt.Equals(utf8.RuneCountInString(long), 500))
	qt.Check(t, qt.IsTrue(utf8.ValidString(long)))
}

// TestFinalizeFailureIsRecordedForTheCaller drives finalize against the provider
// and records the failure as the worker does.
func TestFinalizeFailureIsRecordedForTheCaller(t *testing.T) {
	// The message comes after more than the logged part of the body keeps.
	padding := strings.Repeat("x", 600)

	cases := []struct {
		name    string
		status  int
		body    string
		code    string
		message string
		public  bool
	}{
		{"listed", 400, `{"code":"signing:finalizeSigning","message":"` + tsaRefusal + `"}`, CodeTimestampNotAuthorised, tsaRefusal, true},
		{"under error", 400, `{"error":{"code":"signing:finalizeSigning","message":"no"}}`, CodeProviderRefused, "no", true},
		{"under results", 400, `{"data":{"results":[{"error":{"message":"no"}}]}}`, CodeProviderRefused, "no", true},
		{"long body", 400, `{"trace":"` + padding + `","message":"late"}`, CodeProviderRefused, "late", true},
		{"no message", 400, `{"error":"signature does not match"}`, CodeProviderRefused, "", true},
		{"not json", 400, `<html>Forbidden</html>`, CodeProviderRefused, "", true},
		{"server error", 500, `{"message":"boom"}`, CodeUpstreamUnavailable, "", true},
		{"forbidden is a refusal", 403, `{"message":"Forbidden"}`, CodeProviderRefused, "Forbidden", true},
		{"our credentials", 401, `{"message":"invalid token"}`, CodeUpstreamUnavailable, "", true},
		{"too many calls", 429, `{"message":"slow down"}`, CodeUpstreamUnavailable, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := newSpineOrchestrator(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				_, _ = io.WriteString(w, c.body)
			})
			j := &job.Job{
				JobID: "j1", Flow: job.FlowWebEID, State: job.StateFinalizing, AuthCert: "A",
				Documents: []job.Document{{
					DocumentID: "d1", SessionID: "s1", State: job.DocPending, Format: job.FormatXAdES,
					SignatureValue: base64.StdEncoding.EncodeToString(derOf(t, big.NewInt(7), big.NewInt(9))),
				}},
			}

			err := o.finalize(context.Background(), j)
			qt.Assert(t, qt.IsNotNil(err))
			failFinalize(j, err)

			qt.Check(t, qt.Equals(j.State, job.StateFailed))
			qt.Check(t, qt.DeepEquals(j.Documents[0].Error, &job.Error{Code: c.code, Message: c.message, Public: c.public}))
		})
	}
}

// memoryJobs answers the job store's reads and writes from a map, so no Redis is
// needed: a hook that never calls on to the connection.
type memoryJobs map[string]string

func (memoryJobs) DialHook(next redis.DialHook) redis.DialHook { return next }

func (memoryJobs) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (m memoryJobs) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, cmd redis.Cmder) error {
		key := fmt.Sprint(cmd.Args()[1])
		switch c := cmd.(type) {
		case *redis.StringCmd: // GET
			v, ok := m[key]
			if !ok {
				c.SetErr(redis.Nil)

				return redis.Nil
			}
			c.SetVal(v)
		case *redis.StatusCmd: // SET
			m[key] = fmt.Sprintf("%s", cmd.Args()[2])
		default:
			return fmt.Errorf("memoryJobs: unexpected command %s", cmd.Name())
		}

		return nil
	}
}

// withMemoryJobs gives o a job store holding j.
func withMemoryJobs(t *testing.T, o *Orchestrator, j *job.Job) {
	t.Helper()
	client := redis.NewClient(&redis.Options{})
	client.AddHook(memoryJobs{})
	t.Cleanup(func() { _ = client.Close() })
	o.jobs = job.New(client, 0)
	qt.Assert(t, qt.IsNil(o.jobs.Save(context.Background(), j)))
}

// TestRunJobRecordsAFinalizeRefusalForTheCaller: the worker saves a failed
// finalize with the code and message a caller is told.
func TestRunJobRecordsAFinalizeRefusalForTheCaller(t *testing.T) {
	o := newSpineOrchestrator(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"message":"`+tsaRefusal+`"}`)
	})
	withMemoryJobs(t, o, &job.Job{
		JobID: "j1", Flow: job.FlowWebEID, State: job.StateFinalizing, AuthCert: "A",
		Documents: []job.Document{{
			DocumentID: "d1", SessionID: "s1", State: job.DocPending, Format: job.FormatXAdES,
			SignatureValue: base64.StdEncoding.EncodeToString(derOf(t, big.NewInt(7), big.NewInt(9))),
		}},
	})

	o.RunJob(context.Background(), "j1")

	saved, err := o.jobs.Load(context.Background(), "j1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(saved.State, job.StateFailed))
	qt.Check(t, qt.DeepEquals(saved.Documents[0].Error,
		&job.Error{Code: CodeTimestampNotAuthorised, Message: tsaRefusal, Public: true}))
}

// TestArchiveUploadStepRefusalIsClassified: the provider may refuse the document
// already when it is uploaded.
func TestArchiveUploadStepRefusalIsClassified(t *testing.T) {
	o := newSpineOrchestrator(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/upload") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"not a PDF"}`)

			return
		}
		_, _ = io.WriteString(w, `{"data":{"sessionId":"s1"}}`)
	})

	_, _, _, err := o.ArchiveUpload(context.Background(), "corr", "a.pdf", "application/pdf", "CERT", []byte("X"))

	var refusal *Refusal
	qt.Assert(t, qt.ErrorAs(err, &refusal))
	qt.Check(t, qt.Equals(refusal.Code, CodeProviderRefused))
	qt.Check(t, qt.Equals(refusal.Message, "not a PDF"))
}

// TestArchiveJobDocumentRefusalIsClassified: the same for a document of a job.
func TestArchiveJobDocumentRefusalIsClassified(t *testing.T) {
	o := newSpineOrchestrator(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"message":"no"}`)
	})
	withMemoryJobs(t, o, &job.Job{
		JobID: "j1", Flow: job.FlowWebEID, State: job.StateReady, AuthCert: "A",
		Documents: []job.Document{{DocumentID: "d1", SessionID: "s1", State: job.DocReady}},
	})

	_, _, _, err := o.ArchiveJobDocument(context.Background(), "j1", "d1", false)

	var refusal *Refusal
	qt.Assert(t, qt.ErrorAs(err, &refusal))
	qt.Check(t, qt.Equals(refusal.Code, CodeProviderRefused))
	qt.Check(t, qt.Equals(refusal.Message, "no"))
}

// TestFailFinalizeKeepsOurOwnCauseInside: a failure that is not the provider's is
// not marked for the caller.
func TestFailFinalizeKeepsOurOwnCauseInside(t *testing.T) {
	j := &job.Job{State: job.StateFinalizing, Documents: []job.Document{{DocumentID: "d1", State: job.DocPending}}}

	failFinalize(j, ErrBadSignatureEncoding)

	qt.Check(t, qt.IsFalse(j.Documents[0].Error.Public))
}

// TestDocumentHash: the hash kept on a job's document names what was given.
func TestDocumentHash(t *testing.T) {
	// SHA-256 of "abc", base64.
	const abc = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="

	qt.Check(t, qt.Equals(newDocument(InputDocument{Bytes: []byte("abc")}).DocumentHash, abc))
	qt.Check(t, qt.Equals(newDocument(InputDocument{Hash: "given"}).DocumentHash, "given"))
	qt.Check(t, qt.Equals(newDocument(InputDocument{Files: []InputFile{{Name: "a", Digest: "x"}, {Name: "b", Digest: "y"}}}).DocumentHash, ""))
}
