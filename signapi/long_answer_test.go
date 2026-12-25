package signapi

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/go-quicktest/qt"
)

// A download of exactly the most that is read comes back whole; one byte more is
// an error, and the provider is not asked for it again.
func TestDownloadAtAndOverTheReadLimit(t *testing.T) {
	for _, c := range []struct {
		name string
		size int
		ok   bool
	}{
		{"exactly the limit", 64 << 20, true},
		{"one byte over", 64<<20 + 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls atomic.Int32
			client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(make([]byte, c.size))
			})

			data, err := client.Download(context.Background(), "corr", "s1", "f1", false)
			qt.Check(t, qt.Equals(calls.Load(), 1))
			if c.ok {
				qt.Assert(t, qt.IsNil(err))
				qt.Check(t, qt.Equals(len(data), c.size))

				return
			}
			qt.Check(t, qt.ErrorMatches(err, `signapi: GET .*: answer is longer than \d+ bytes`))
			qt.Check(t, qt.HasLen(data, 0))
		})
	}
}
