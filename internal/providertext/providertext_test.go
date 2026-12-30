package providertext

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/go-quicktest/qt"
)

func TestCleanTakesOutWhatLooksLikeAToken(t *testing.T) {
	for in, want := range map[string]string{
		"bad eyJhbGciOiJFUzI1NiJ9.eyJhIjoxfQ.c2ln end":                        "bad [removed] end",
		"Authorization: Bearer abc.def-ghi was refused":                       "Authorization: Bearer [removed] was refused",
		"sent access_token=abcdefghij&x=1":                                    "sent access_token=[removed]&x=1",
		`body {"client_secret": "s3cretvalue", "a": 1}`:                       `body {"client_secret": "[removed]", "a": 1}`,
		"grant 0f3a9c5e7b1d4f6a8c2e0b9d7f5a3c1e8b6d4f2a0c9e7b5d is not known": "grant [removed] is not known",
		"sent code=abcdefghij&x=1":                                            "sent code=[removed]&x=1",
		"token=4bf92f3577b34da6a3ce929d0e0e4736":                              "token=[removed]",
	} {
		qt.Check(t, qt.Equals(Clean(in), want), qt.Commentf("%s", in))
	}
}

// What a person or an operator reads a refusal for stays as it is.
func TestCleanLeavesAnOrdinaryMessage(t *testing.T) {
	for _, in := range []string{
		"",
		"invalid token signature",
		"HTTP Status: Forbidden - possible test environment signature",
		"Kļūda: sertifikāts nav derīgs (error code: 17)",
		"eu.europa.esig.dss.model.DSSException: no SignatureValue",
		"abcdefghijklmnopqrstuvwxyzabcdefghij",
		"0123456789012345678901234567890",
		// What an operator searches by, and what the provider names a refusal with.
		`{"code":"signing:finalizeSigning"}`,
		"code: finalizeSigning",
		"request 550e8400-e29b-41d4-a716-446655440000 and 550E8400-E29B-41D4-A716-446655440000",
		"trace 4bf92f3577b34da6a3ce929d0e0e4736",
		"trace_id=4bf92f3577b34da6a3ce929d0e0e4736",
	} {
		qt.Check(t, qt.Equals(Clean(in), in))
	}
}

func TestCleanKeepsPrintableTextOfAtMostMaxBytes(t *testing.T) {
	// A line break, a tab or a no-break space parts words; what else cannot be
	// printed goes.
	qt.Check(t, qt.Equals(Clean("a\nb\tc\x00d\u00a0e\u2028f\x1b\u202eg\xff"), "a b cd e fg"))
	qt.Check(t, qt.Equals(Clean(strings.Repeat("a", Max)), strings.Repeat("a", Max)))
	qt.Check(t, qt.Equals(Clean(strings.Repeat("a", Max+1)), strings.Repeat("a", Max)))

	// A character that would be cut in two is left out whole.
	got := Clean("a" + strings.Repeat("ē", Max))
	qt.Check(t, qt.Equals(len(got), Max-1))
	qt.Check(t, qt.IsTrue(utf8.ValidString(got)))

	// A token across the cut leaves no part of itself.
	got = Clean(strings.Repeat("a ", 250) + "0f3a9c5e7b1d4f6a8c2e0b9d7f5a3c1e8b6d4f2a0c9e7b5d")
	qt.Check(t, qt.IsFalse(strings.Contains(got, "0f3a")), qt.Commentf("%s", got))
}
