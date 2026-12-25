package routes

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	api "github.com/signbyte/eparaksts-signer"
)

// A container longer than the service reads is not handed on as if it were the
// whole one: the request fails as one the provider did not answer.
func TestArchiveOverlongContainerIsNotHandedOn(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/start"):
			_, _ = io.WriteString(w, `{"data":{"sessionId":"s1"}}`)
		case strings.HasSuffix(r.URL.Path, "/upload"):
			_, _ = io.WriteString(w, `{"data":{"id":"doc-1"}}`)
		case strings.HasSuffix(r.URL.Path, "/addArchive"), strings.HasSuffix(r.URL.Path, "/close"):
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/doc-1"):
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(make([]byte, 64<<20+1))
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

	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusBadGateway))
	body, err := resp.BodyUncompressed()
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.StringContains(string(body), `"code":"err:upstream:unavailable"`))
}
