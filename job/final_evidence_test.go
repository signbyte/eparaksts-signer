package job

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
	"github.com/redis/go-redis/v9"
)

// answer answers every command itself and keeps what was sent, so no Redis is
// needed.
type answer struct {
	sent [][]any
	err  error
}

func (*answer) DialHook(next redis.DialHook) redis.DialHook { return next }

func (*answer) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (a *answer) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, cmd redis.Cmder) error {
		a.sent = append(a.sent, cmd.Args())
		if a.err != nil {
			cmd.SetErr(a.err)

			return a.err
		}
		if c, ok := cmd.(*redis.BoolCmd); ok {
			c.SetVal(len(a.sent) == 1)
		}

		return nil
	}
}

func answered(t *testing.T, a *answer) *Store {
	t.Helper()

	client := redis.NewClient(&redis.Options{})
	client.AddHook(a)
	t.Cleanup(func() { _ = client.Close() })

	return New(client, 10*time.Minute)
}

// The claim must be one command that Redis decides: a read followed by a write
// lets two status reads both be first.
func TestTheFinalEvidenceIsClaimedInOneCommand(t *testing.T) {
	a := &answer{}
	s := answered(t, a)

	first, err := s.ClaimFinalEvidence(context.Background(), "j1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(first))

	second, err := s.ClaimFinalEvidence(context.Background(), "j1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsFalse(second))

	want := []any{"set", "final:j1", "1", "ex", int64(600), "nx"}
	qt.Check(t, qt.DeepEquals(a.sent, [][]any{want, want}))
}

func TestAnUnansweredClaimIsAnErrorAndNotASecondPlace(t *testing.T) {
	down := errors.New("connection refused")

	_, err := answered(t, &answer{err: down}).ClaimFinalEvidence(context.Background(), "j1")
	qt.Check(t, qt.ErrorIs(err, down))
}
