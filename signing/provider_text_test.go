package signing

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
)

// longText is a provider's value that runs on, with a token in it.
var longText = "VALUE-STARTS " + echoedToken + " " + strings.Repeat("s ", 1<<19)

// The client library puts what the provider answered into the errors of its own
// checks; those are cut and cleared too before they are logged or stored.
func TestCSCAnswerThatFailsACheckIsKeptShort(t *testing.T) {
	long, err := json.Marshal(longText)
	qt.Assert(t, qt.IsNil(err))

	for name, body := range map[string]string{
		"the key's status":         `{"key":{"status":` + string(long) + `}}`,
		"the certificate's status": `{"key":{"status":"enabled"},"cert":{"status":` + string(long) + `}}`,
	} {
		t.Run(name, func(t *testing.T) {
			c := newCSCWithBadAnswer(t)
			j := c.started(t)
			c.broken, c.body, c.status = "credentials/info", body, http.StatusOK
			c.callback(t, j, "registration")
			c.assertValueKeptShort(t)
		})
	}

	t.Run("the credential the sign token names", func(t *testing.T) {
		c := newCSCWithBadAnswer(t)
		j := c.started(t)
		c.callback(t, j, "registration")
		j, err := c.o.jobs.Load(t.Context(), "j1")
		qt.Assert(t, qt.IsNil(err))
		c.broken, c.status = "oauth2/token", http.StatusOK
		c.body = `{"access_token":"x","token_type":"Bearer","authorization_details":[{"type":"digest_signing","sign_identity_id":` +
			string(long) + `,"num_signatures":1,"digests":[]}]}`
		c.callback(t, j, "signing")
		c.assertValueKeptShort(t)
	})
}

func (c *cscWithBadAnswer) assertValueKeptShort(t *testing.T) {
	t.Helper()
	j, err := c.o.jobs.Load(t.Context(), "j1")
	qt.Assert(t, qt.IsNil(err))
	all := c.written(t, j)
	qt.Check(t, qt.StringContains(all, "VALUE-STARTS"))
	assertShort(t, all)
}
