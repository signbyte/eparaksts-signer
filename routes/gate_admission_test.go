package routes

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	api "github.com/signbyte/eparaksts-signer"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// gateApp runs the service against a stand-in provider that refuses every call,
// and counts the calls: what the gate turned away never reaches it.
func gateApp(t *testing.T) (*azugo.TestApp, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(provider.Close)
	t.Setenv("SIGNAPI_BASE_URL", provider.URL)
	t.Setenv("TX_BASE_URL", provider.URL)

	service := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(service)))
	app := azugo.NewTestApp(service.App)
	app.Start(t)
	t.Cleanup(app.Stop)
	t.Cleanup(service.Orchestrator().WaitClosing)

	return app, calls
}

func gatePost(t *testing.T, app *azugo.TestApp, path, scope, contentType string, body []byte) (int, string) {
	t.Helper()
	tc := app.TestClient()
	resp, err := tc.Post(path, body,
		tc.WithHeader("X-Test-Scopes", scope),
		tc.WithHeader("Content-Type", contentType))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	raw, err := resp.BodyUncompressed()
	qt.Assert(t, qt.IsNil(err))

	return resp.StatusCode(), string(raw)
}

// prepareCard is a card signing of one file, sent with its bytes.
func prepareCard(t *testing.T, fileName, format string, data []byte) ([]byte, string) {
	t.Helper()
	meta, err := json.Marshal(map[string]any{
		"signingCertificate": "MIIsigning",
		"documents": []map[string]any{{
			"documentId": "doc-1", "fileRef": "f1", "fileName": fileName,
			"mimeType": "application/octet-stream", "signatureFormat": format,
		}},
	})
	qt.Assert(t, qt.IsNil(err))
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	qt.Assert(t, qt.IsNil(w.WriteField("metadata", string(meta))))
	fw, err := w.CreateFormFile("f1", fileName)
	qt.Assert(t, qt.IsNil(err))
	_, err = fw.Write(data)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(w.Close()))

	return buf.Bytes(), w.FormDataContentType()
}

// blankFormPDF is samplePDF with a form that has a place to sign and nothing in
// it: a signature field without a value, as a form waiting to be signed has.
func blankFormPDF() []byte {
	base := samplePDF()
	prevXref := bytes.Index(base, []byte("xref"))

	var b bytes.Buffer
	b.Write(base)
	offsets := map[int]int{}
	obj := func(num int, body string) {
		offsets[num] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", num, body)
	}
	obj(4, "<< /FT /Sig /T (Signature1) /Type /Annot /Subtype /Widget /Rect [0 0 0 0] /F 132 /P 3 0 R >>")
	obj(1, "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >> >>")

	xrefAt := b.Len()
	fmt.Fprintf(&b, "xref\n0 1\n0000000000 65535 f \n1 1\n%010d 00000 n \n4 1\n%010d 00000 n \n",
		offsets[1], offsets[4])
	fmt.Fprintf(&b, "trailer\n<< /Size 5 /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n", prevXref, xrefAt)

	return b.Bytes()
}

// A form that waits to be signed is not a signed document: it cannot be
// validated or archive-timestamped, and it can be signed.
func TestGateTakesABlankFormAsUnsigned(t *testing.T) {
	app, calls := gateApp(t)

	for path, scope := range map[string]string{
		"/api/v1/validations":        "signatures:read",
		"/api/v1/archive-timestamps": "signatures:write",
	} {
		body, ct := multipartBody(t, "file", "form.pdf", blankFormPDF(), map[string]string{"authCertificate": "CERT"})
		status, answer := gatePost(t, app, path, scope, ct, body)
		qt.Check(t, qt.Equals(status, fasthttp.StatusUnprocessableEntity), qt.Commentf("%s: %s", path, answer))
		qt.Check(t, qt.StringContains(answer, "err:signing:uploadRejected"), qt.Commentf("%s", path))
		qt.Check(t, qt.StringContains(answer, "carries no signature"), qt.Commentf("%s", path))
	}
	qt.Assert(t, qt.Equals(calls.Load(), int32(0)))

	body, ct := prepareCard(t, "form.pdf", "PAdES", blankFormPDF())
	status, answer := gatePost(t, app, "/api/v1/signatures/prepare?flow=webEid", "signatures:create", ct, body)
	// Past the gate: the stand-in provider was asked, and its refusal is the answer.
	qt.Check(t, qt.Equals(status, fasthttp.StatusBadGateway), qt.Commentf("%s", answer))
	qt.Check(t, qt.IsTrue(calls.Load() > 0))
}

// A small container whose signature file is full of elements is too large for
// both kinds of upload, and never reaches the provider.
func TestGateRefusesASignatureFileFullOfElements(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	writeMimetype(t, zw)
	for name, content := range map[string]string{
		"doc1.txt":                 "hello",
		"META-INF/signatures0.xml": "<r>" + strings.Repeat("<a/>", 100_000) + "</r>",
	} {
		w, err := zw.Create(name)
		qt.Assert(t, qt.IsNil(err))
		_, err = io.WriteString(w, content)
		qt.Assert(t, qt.IsNil(err))
	}
	qt.Assert(t, qt.IsNil(zw.Close()))
	app, calls := gateApp(t)

	body, ct := multipartBody(t, "file", "c.asice", buf.Bytes(), nil)
	status, answer := gatePost(t, app, "/api/v1/validations", "signatures:read", ct, body)
	qt.Check(t, qt.Equals(status, fasthttp.StatusRequestEntityTooLarge), qt.Commentf("%s", answer))
	qt.Check(t, qt.StringContains(answer, "err:signing:fileTooLarge"))

	body, ct = prepareCard(t, "c.asice", "XAdES", buf.Bytes())
	status, answer = gatePost(t, app, "/api/v1/signatures/prepare?flow=webEid", "signatures:create", ct, body)
	qt.Check(t, qt.Equals(status, fasthttp.StatusRequestEntityTooLarge), qt.Commentf("%s", answer))
	qt.Check(t, qt.StringContains(answer, "err:signing:fileTooLarge"))
	qt.Check(t, qt.Equals(calls.Load(), int32(0)))
}
