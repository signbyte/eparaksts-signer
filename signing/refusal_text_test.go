package signing

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"

	"github.com/signbyte/eparaksts-signer/internal/outbound/outboundtest"
	"github.com/signbyte/eparaksts-signer/signapi"
)

// echoedToken is a token a provider writes back in its refusal.
const echoedToken = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJzb21lYm9keSJ9.c2lnbmF0dXJlMTIzNDU2Nzg5MA"

// hugeRefusal is a refusal as JSON whose description, and whose code, are far
// longer than anything worth keeping, with a token and control characters in it.
func hugeRefusal(t *testing.T) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"error":             "invalid_request " + strings.Repeat("c ", 1<<19),
		"error_description": "DESCRIPTION-STARTS\r\n\x1b " + echoedToken + " " + strings.Repeat("d ", 1<<19),
	})
	qt.Assert(t, qt.IsNil(err))

	return string(body)
}

// assertShort is that what was written holds no token, no control character of
// the refusal and no more of it than the cut leaves.
func assertShort(t *testing.T, written string) {
	t.Helper()
	qt.Check(t, qt.IsTrue(len(written) < 8<<10), qt.Commentf("%d bytes", len(written)))
	qt.Check(t, qt.IsFalse(strings.Contains(written, "eyJ")), qt.Commentf("the token: %.600s", written))
	qt.Check(t, qt.IsFalse(strings.Contains(written, `\u001b`)), qt.Commentf("%.600s", written))
}

// A refusal of any of the four CSC calls is cut and cleared of tokens before it
// is logged, stored or returned.
func TestCSCRefusalIsKeptShort(t *testing.T) {
	t.Run("the pushed authorization", func(t *testing.T) {
		c := newCSCWithBadAnswer(t)
		c.broken, c.body, c.status = "pushed_authorize", hugeRefusal(t), http.StatusBadRequest
		_, err := scanFlow(c.o).BeginAuthorization(outboundtest.Open(t), cscJob())
		qt.Assert(t, qt.IsNotNil(err))
		qt.Check(t, qt.StringContains(err.Error(), "DESCRIPTION-STARTS"))
		assertShort(t, err.Error())
	})
	for _, call := range []string{"oauth2/token", "credentials/info"} {
		t.Run(call, func(t *testing.T) {
			c := newCSCWithBadAnswer(t)
			j := c.started(t)
			c.broken, c.body, c.status = call, hugeRefusal(t), http.StatusBadRequest
			c.callback(t, j, "registration")
			c.assertKeptShort(t)
		})
	}
	t.Run("signatures/signHash", func(t *testing.T) {
		c := newCSCWithBadAnswer(t)
		j := c.started(t)
		c.callback(t, j, "registration")
		j, err := c.o.jobs.Load(t.Context(), "j1")
		qt.Assert(t, qt.IsNil(err))
		c.callback(t, j, "signing")
		c.broken, c.body, c.status = "signatures/signHash", hugeRefusal(t), http.StatusBadRequest
		c.o.RunJob(t.Context(), "j1")
		c.assertKeptShort(t)
	})
}

func (c *cscWithBadAnswer) assertKeptShort(t *testing.T) {
	t.Helper()
	j, err := c.o.jobs.Load(t.Context(), "j1")
	qt.Assert(t, qt.IsNil(err))
	all := c.written(t, j)
	qt.Check(t, qt.StringContains(all, "DESCRIPTION-STARTS"))
	assertShort(t, all)
}

// The signing service's message of a refusal is passed on to the caller, so it
// is cut and cleared the same way; the list of known messages still reads the
// whole of it.
func TestSignAPIRefusalMessageIsKeptShort(t *testing.T) {
	o := &Orchestrator{log: newCSCWithBadAnswer(t).o.log}
	message := "refused " + echoedToken + " " + strings.Repeat("ē", 1<<19) + " " + tsaRefusal

	err := o.classifyUpstream(providerFinalize, "corr", &signapi.APIError{Status: 400, Message: message})
	var refusal *Refusal
	qt.Assert(t, qt.ErrorAs(err, &refusal))
	qt.Check(t, qt.StringContains(refusal.Message, "refused"))
	qt.Check(t, qt.IsFalse(strings.Contains(refusal.Message, "eyJ")), qt.Commentf("%.200s", refusal.Message))
	qt.Check(t, qt.IsTrue(len(refusal.Message) <= 512), qt.Commentf("%d bytes", len(refusal.Message)))
	qt.Check(t, qt.Not(qt.Equals(refusal.Code, CodeProviderRefused)))
}
