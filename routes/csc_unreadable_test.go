package routes

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	api "github.com/signbyte/eparaksts-signer"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// A signing provider that answers the first authorization with a page, or with
// nothing, is an upstream fault: a 502 with none of the answer in it.
func TestCSCPrepareOnAnUnreadableProviderAnswerIsAnUpstreamFault(t *testing.T) {
	for name, body := range map[string]string{
		"a page":        "<html>PAGE-TEXT-OF-THE-PROVIDER</html>",
		"an empty body": "",
	} {
		t.Run(name, func(t *testing.T) {
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/oauth2/pushed_authorize"):
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, body)
				case strings.HasSuffix(r.URL.Path, "/start"):
					_, _ = io.WriteString(w, `{"data":{"sessionId":"s1"}}`)
				default: // the token endpoint and the digest upload
					_, _ = io.WriteString(w, `{"access_token":"t","expires_in":600}`)
				}
			}))
			t.Cleanup(provider.Close)
			t.Setenv("SIGNAPI_BASE_URL", provider.URL)
			t.Setenv("TX_BASE_URL", provider.URL)
			t.Setenv("CSC_CLIENT_ID", "the-csc-client")

			service := api.TestApp(t)
			qt.Assert(t, qt.IsNil(Init(service)))
			app := azugo.NewTestApp(service.App)
			app.Start(t)
			t.Cleanup(app.Stop)
			t.Cleanup(service.Orchestrator().WaitClosing)

			tc := app.TestClient()
			resp, err := tc.Post("/api/v1/signatures/prepare?flow=cscEidScan", []byte(cscPrepareBody("MIIauth")),
				tc.WithHeader("X-Test-Scopes", "signatures:create"),
				tc.WithHeader("Content-Type", "application/json"))
			qt.Assert(t, qt.IsNil(err))
			defer fasthttp.ReleaseResponse(resp)
			status, answer := prepareCode(t, resp)

			qt.Check(t, qt.Equals(status, fasthttp.StatusBadGateway), qt.Commentf("%s", answer))
			qt.Check(t, qt.StringContains(answer, "err:upstream:unavailable"))
			qt.Check(t, qt.IsFalse(strings.Contains(answer, "PAGE-TEXT")))
		})
	}
}
