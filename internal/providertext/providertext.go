// Package providertext makes what a provider wrote in a refusal fit to be logged,
// stored and passed on: a provider answers with what it likes, at any length, and
// may write back what it was sent.
package providertext

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Max is the most bytes of a provider's text that is kept.
const Max = 512

// removed stands where something that looks like a token stood.
const removed = "[removed]"

var (
	// A token in the JWS or JWE compact form, whole or cut short.
	compactToken = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}(\.[A-Za-z0-9_-]*)*`)
	// What follows an authorization scheme.
	schemeToken = regexp.MustCompile(`(?i)\b(bearer|dpop)(\s+)[A-Za-z0-9._~+/=-]{8,}`)
	// The value of a member or parameter that is named for a secret.
	namedSecret = regexp.MustCompile(`(?i)\b(access_token|refresh_token|id_token|token|client_secret|code_verifier|sad|assertion|password|secret)(["']?=["']?|["']?:\s*["']?)[^\s"'&,;{}\[\]]{8,}`)
	// An authorization code in a query or a form. After a colon, "code" is a
	// provider's name for what went wrong, which is kept.
	codeParameter = regexp.MustCompile(`(?i)\b(code=)[^\s"'&,;{}\[\]]{8,}`)
	// The shapes of a UUID and of a trace id, alone or after a name or a path.
	identifierRun = regexp.MustCompile(`^(.*[=/])?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-f]{32})$`)
	// A long unbroken run of the characters tokens are written in.
	longRun = regexp.MustCompile(`[A-Za-z0-9_+/=~-]{32,}`)
)

// Clean is s with what looks like a token taken out, and no more than Max bytes
// of it, cut between characters. A line break or another space becomes a blank;
// what else cannot be printed is dropped. A run of 32 or more characters with a
// digit among them is taken for a token, unless it has the shape of a UUID or of
// a trace id: an operator searches by those.
func Clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}

		return r
	}, s)

	// Before the cut, so that no part of a token is left at its edge.
	s = compactToken.ReplaceAllLiteralString(s, removed)
	s = schemeToken.ReplaceAllString(s, "${1}${2}"+removed)
	s = namedSecret.ReplaceAllString(s, "${1}${2}"+removed)
	s = codeParameter.ReplaceAllString(s, "${1}"+removed)
	s = longRun.ReplaceAllStringFunc(s, func(run string) string {
		if strings.ContainsAny(run, "0123456789") && !identifier(run) {
			return removed
		}

		return run
	})

	if len(s) <= Max {
		return s
	}
	end := Max
	for !utf8.RuneStart(s[end]) {
		end--
	}

	return s[:end]
}

// identifier reports that run is a UUID or a trace id, with no more before it
// than a short name or path.
func identifier(run string) bool {
	m := identifierRun.FindStringSubmatch(run)

	return m != nil && len(m[1]) < 32
}

// CleanJSON is body with every string in it, names included, as Clean leaves it,
// and with the whole value of a name that means a secret taken out,
// for an answer that is passed on as the JSON it is. A body that needs nothing
// is answered byte for byte; one that is no JSON is cleaned as one text.
func CleanJSON(body []byte) []byte {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()

	var value any
	if err := decoder.Decode(&value); err != nil || decoder.Decode(new(any)) != io.EOF {
		return []byte(Clean(string(body)))
	}

	changed := false
	value = cleaned(value, &changed)
	if !changed {
		return body
	}
	out, err := json.Marshal(value)
	if err != nil {
		return []byte(Clean(string(body)))
	}

	return out
}

func cleaned(value any, changed *bool) any {
	switch v := value.(type) {
	case string:
		out := Clean(v)
		*changed = *changed || out != v

		return out
	case []any:
		for i := range v {
			v[i] = cleaned(v[i], changed)
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for name, member := range v {
			clean := Clean(name)
			*changed = *changed || clean != name
			if secretName(clean) && member != nil && member != "" {
				*changed = *changed || member != removed
				out[clean] = removed

				continue
			}
			out[clean] = cleaned(member, changed)
		}

		return out
	}

	return value
}

// secretName reports that a member of this name holds a secret, whatever its
// value looks like. "token_type" and "code" are no secrets.
func secretName(name string) bool {
	name = strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
	switch name {
	case "sad", "codeverifier", "authorization", "cookie":
		return true
	}
	for _, end := range []string{"token", "secret", "password", "assertion", "apikey", "privatekey"} {
		if strings.HasSuffix(name, end) {
			return true
		}
	}

	return false
}
