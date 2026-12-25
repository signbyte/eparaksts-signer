package signing

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
	"github.com/redis/go-redis/v9"

	"github.com/signbyte/eparaksts-signer/internal/redistest"
	"github.com/signbyte/eparaksts-signer/job"
)

// A job the worker is finishing when the service is stopped is finished and
// saved as it ended: the stop cancels the worker's context, not the job's.
func TestStopKeepsTheOutcomeOfTheJobBeingFinished(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	o := newSpineOrchestrator(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api-sign/v1.0/finalizeSigning" {
			close(entered)
			<-release
		}
		_, _ = io.WriteString(w, `{}`)
	})
	options, err := redis.ParseURL(redistest.Start(t).URL)
	qt.Assert(t, qt.IsNil(err))
	client := redis.NewClient(options)
	t.Cleanup(func() { _ = client.Close() })
	o.jobs = job.New(client, time.Minute)

	signature := make([]byte, 96)
	signature[0], signature[48] = 1, 1
	qt.Assert(t, qt.IsNil(o.jobs.Save(context.Background(), &job.Job{
		JobID: "j1", Flow: job.FlowWebEID, State: job.StateFinalizing, AuthCert: "A",
		Documents: []job.Document{{DocumentID: "d1", SessionID: "s1", SignatureValue: base64.StdEncoding.EncodeToString(signature)}},
	})))
	qt.Assert(t, qt.IsNil(o.jobs.EnqueueWork(context.Background(), "j1")))

	// As the application does at a stop: the context first, then the task.
	ctx, cancel := context.WithCancel(context.Background())
	w := NewWorker(o)
	qt.Assert(t, qt.IsNil(w.Start(ctx)))
	<-entered
	cancel()
	stopped := make(chan struct{})
	go func() {
		w.Stop()
		close(stopped)
	}()
	close(release)
	<-stopped

	j, err := o.jobs.Load(context.Background(), "j1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(j.State, job.StateReady))
}
