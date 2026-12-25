package routes

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	api "github.com/signbyte/eparaksts-signer"
	"github.com/signbyte/eparaksts-signer/job"
)

// archiveAgainst sends one archive-timestamp request to the service, whose
// provider answers addArchive with status and body.
func archiveAgainst(t *testing.T, status int, body string) (int, map[string]any, string) {
	t.Helper()

	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/start"):
			_, _ = io.WriteString(w, `{"data":{"sessionId":"s1"}}`)
		case strings.HasSuffix(r.URL.Path, "/upload"):
			_, _ = io.WriteString(w, `{"data":{"id":"doc-1"}}`)
		case strings.HasSuffix(r.URL.Path, "/addArchive"):
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		case strings.HasSuffix(r.URL.Path, "/close"):
			w.WriteHeader(http.StatusOK)
		default: // the token endpoint
			_, _ = io.WriteString(w, `{"access_token":"t","expires_in":600}`)
		}
	}))
	t.Cleanup(provider.Close)

	t.Setenv("SIGNAPI_BASE_URL", provider.URL)
	t.Setenv("TX_BASE_URL", provider.URL)
	t.Setenv("EPARAKSTS_CLIENT_ID", "client")
	t.Setenv("EPARAKSTS_CLIENT_SECRET", "secret")
	t.Setenv("UPLOAD_HARDENING", "false")

	service := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(service)))
	app := azugo.NewTestApp(service.App)
	app.Start(t)
	t.Cleanup(app.Stop)
	// Runs first: the session close finishes before the provider goes away.
	t.Cleanup(service.Orchestrator().WaitClosing)

	tc := app.TestClient()
	form, ct := multipartBody(t, "file", "signed.edoc", []byte("EDOC"), map[string]string{"authCertificate": "CERT"})
	resp, err := tc.Post("/api/v1/archive-timestamps", form,
		tc.WithHeader("X-Test-Scopes", "signatures:write"),
		tc.WithHeader("Content-Type", ct),
	)
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	raw, err := resp.BodyUncompressed()
	qt.Assert(t, qt.IsNil(err))

	problem := map[string]any{}
	qt.Assert(t, qt.IsNil(json.Unmarshal(raw, &problem)), qt.Commentf("%s", raw))

	return resp.StatusCode(), problem, string(raw)
}

func TestArchiveRefusalCarriesTheProvidersMessage(t *testing.T) {
	status, problem, raw := archiveAgainst(t, http.StatusBadRequest,
		`{"error":{"code":"signing:addArchive","message":"The document with name 'document.pdf' is not a PDF."}}`)

	qt.Check(t, qt.Equals(status, fasthttp.StatusUnprocessableEntity))
	qt.Check(t, qt.Equals(problem["code"], any("err:signing:providerRefused")))
	qt.Check(t, qt.Equals(problem["detail"], any("The document with name 'document.pdf' is not a PDF.")))
	qt.Check(t, qt.IsFalse(strings.Contains(raw, "returned 400")), qt.Commentf("%s", raw))
}

func TestArchiveStatusThatIsNoRefusalIsUnavailable(t *testing.T) {
	for _, c := range []struct {
		upstream, status int
		code             string
	}{
		{http.StatusForbidden, fasthttp.StatusUnprocessableEntity, "err:signing:providerRefused"},
		{http.StatusUnauthorized, fasthttp.StatusBadGateway, "err:upstream:unavailable"},
		{http.StatusTooManyRequests, fasthttp.StatusBadGateway, "err:upstream:unavailable"},
	} {
		t.Run(http.StatusText(c.upstream), func(t *testing.T) {
			status, problem, raw := archiveAgainst(t, c.upstream, `{"message":"the provider's words"}`)

			qt.Check(t, qt.Equals(status, c.status))
			qt.Check(t, qt.Equals(problem["code"], any(c.code)))
			qt.Check(t, qt.Equals(strings.Contains(raw, "the provider's words"), c.status == fasthttp.StatusUnprocessableEntity),
				qt.Commentf("%s", raw))
		})
	}
}

// TestStatusCarriesTheDocumentHash: the status answer names what each document
// was given to sign, and says nothing when the job does not know.
func TestStatusCarriesTheDocumentHash(t *testing.T) {
	j := &job.Job{JobID: "j1", State: job.StateReady, Documents: []job.Document{
		{DocumentID: "d1", State: job.DocReady, DocumentHash: "aGFzaA=="},
		{DocumentID: "d2", State: job.DocReady},
	}}

	out, err := json.Marshal(buildStatus(j).Documents)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(string(out), `[{"documentId":"d1","state":"READY","downloadUrl":"/api/v1/signatures/j1/documents/d1","documentHash":"aGFzaA=="},`+
		`{"documentId":"d2","state":"READY","downloadUrl":"/api/v1/signatures/j1/documents/d2"}]`))
}

func TestArchiveProviderFaultStaysUnavailable(t *testing.T) {
	status, problem, raw := archiveAgainst(t, http.StatusInternalServerError, `{"message":"boom"}`)

	qt.Check(t, qt.Equals(status, fasthttp.StatusBadGateway))
	qt.Check(t, qt.Equals(problem["code"], any("err:upstream:unavailable")))
	qt.Check(t, qt.IsFalse(strings.Contains(raw, "boom")), qt.Commentf("%s", raw))
}

// TestStatusNeverCarriesOurOwnErrorText: documents[].error is what was recorded
// for the caller, or the general code with no message.
func TestStatusNeverCarriesOurOwnErrorText(t *testing.T) {
	refused := &job.Job{JobID: "j1", State: job.StateFinalizing, Documents: []job.Document{{DocumentID: "d1"}}}
	refused.FailPublic("err:signing:providerRefused", "Forbidden")

	ours := &job.Job{JobID: "j2", State: job.StateFinalizing, Documents: []job.Document{{DocumentID: "d1"}}}
	ours.Fail("signapi:finalize_failed", `signapi: POST /api-sign/v1.0/finalizeSigning returned 400: {"secret":"body"}`)

	out, err := json.Marshal(buildStatus(refused).Documents[0].Error)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(string(out), `{"code":"err:signing:providerRefused","message":"Forbidden"}`))

	out, err = json.Marshal(buildStatus(ours).Documents[0].Error)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(string(out), `{"code":"err:signing:failed","message":""}`))
}

// TestProviderMessagesFileIsUsed: the deployment's own entry gives a refusal its
// code.
func TestProviderMessagesFileIsUsed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "messages.yaml")
	qt.Assert(t, qt.IsNil(os.WriteFile(path,
		[]byte("- operation: archive\n  contains: quota\n  code: err:signing:x\n"), 0o600)))
	t.Setenv("PROVIDER_MESSAGES_FILE", path)

	status, problem, raw := archiveAgainst(t, http.StatusBadRequest, `{"message":"quota used up"}`)

	qt.Check(t, qt.Equals(status, fasthttp.StatusUnprocessableEntity))
	qt.Check(t, qt.Equals(problem["code"], any("err:signing:x")), qt.Commentf("%s", raw))
}

// TestProviderMessagesFileThatDoesNotParseStopsTheStart.
func TestProviderMessagesFileThatDoesNotParseStopsTheStart(t *testing.T) {
	// The test app sets the required settings; a second one reads the file.
	api.TestApp(t)

	path := filepath.Join(t.TempDir(), "messages.yaml")
	qt.Assert(t, qt.IsNil(os.WriteFile(path, []byte("- operation: [\n"), 0o600)))
	t.Setenv("PROVIDER_MESSAGES_FILE", path)

	_, err := api.New(nil, "0.0.0-test")
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.IsTrue(strings.Contains(err.Error(), "PROVIDER_MESSAGES_FILE")), qt.Commentf("%s", err))
}
