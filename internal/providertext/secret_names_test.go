package providertext

import (
	"encoding/json"
	"testing"

	"github.com/go-quicktest/qt"
)

// What stands under a name that means a secret is taken out whatever it looks
// like, at any depth; what stands under another name is cleared as text is.
func TestCleanJSONTakesOutTheValuesOfSecretNames(t *testing.T) {
	got := CleanJSON([]byte(`{"refresh_token":"abcdefghij123456789","access_token":"short","Token":"x1",` +
		`"deep":[{"client_secret":"s3cret","clientSecret":"s3cret","SAD":"x1y2z3","password":12345678,` +
		`"assertion":{"inner":"x1y2z3"},"code_verifier":"x1y2z3","Authorization":"Basic x1y2z3","api-key":"x1y2z3",` +
		`"private_key":"x1y2z3","cookie":["x1y2z3"],"secret":""}],` +
		`"token_type":"Bearer","code":"signing:finalizeSigning","credentialID":"cred-1","message":"refused","empty_token":null}`))

	var have any
	qt.Assert(t, qt.IsNil(json.Unmarshal(got, &have)))
	var want any
	qt.Assert(t, qt.IsNil(json.Unmarshal([]byte(`{"refresh_token":"[removed]","access_token":"[removed]","Token":"[removed]",`+
		`"deep":[{"client_secret":"[removed]","clientSecret":"[removed]","SAD":"[removed]","password":"[removed]",`+
		`"assertion":"[removed]","code_verifier":"[removed]","Authorization":"[removed]","api-key":"[removed]",`+
		`"private_key":"[removed]","cookie":"[removed]","secret":""}],`+
		`"token_type":"Bearer","code":"signing:finalizeSigning","credentialID":"cred-1","message":"refused","empty_token":null}`), &want)))
	qt.Check(t, qt.DeepEquals(have, want), qt.Commentf("%s", got))
}

// A body with nothing to take out is answered byte for byte.
func TestCleanJSONLeavesAnOrdinaryBodyAsItCame(t *testing.T) {
	body := `{ "error": "file is not signed",  "token_type": "Bearer", "secret": "" }`
	qt.Check(t, qt.Equals(string(CleanJSON([]byte(body))), body))
}
