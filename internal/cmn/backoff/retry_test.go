// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

package backoff

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dagucloud/dagu/v2/internal/cmn/logger"
	"github.com/stretchr/testify/assert"
)

func TestRetry(t *testing.T) {
	t.Run("SuccessfulRetry", func(t *testing.T) {
		// Operation succeeds after 2 failures
		attempts := 0
		op := func(_ context.Context) error {
			attempts++
			if attempts < 3 {
				return errors.New("temporary error")
			}
			return nil
		}

		policy := NewConstantBackoffPolicy(10 * time.Millisecond)
		err := Retry(context.Background(), op, policy, nil)

		assert.NoError(t, err)
		assert.Equal(t, 3, attempts)
	})

	t.Run("NonRetriableError", func(t *testing.T) {
		// Operation returns non-retriable error
		permanentErr := errors.New("permanent error")
		attempts := 0
		op := func(_ context.Context) error {
			attempts++
			return permanentErr
		}

		isRetriable := func(err error) bool {
			return err != permanentErr
		}

		policy := NewConstantBackoffPolicy(10 * time.Millisecond)
		err := Retry(context.Background(), op, policy, isRetriable)

		assert.Equal(t, permanentErr, err)
		assert.Equal(t, 1, attempts) // Should not retry
	})

	t.Run("ContextCancellation", func(t *testing.T) {
		// Context canceled during operation
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // Cancel immediately

		op := func(ctx context.Context) error {
			return ctx.Err()
		}

		policy := NewConstantBackoffPolicy(10 * time.Millisecond)
		err := Retry(ctx, op, policy, nil)

		assert.Equal(t, context.Canceled, err)
	})

	t.Run("ContextCancellationDuringWait", func(t *testing.T) {
		// Context canceled during backoff wait
		ctx, cancel := context.WithCancel(context.Background())
		attempts := 0

		op := func(_ context.Context) error {
			attempts++
			return errors.New("error")
		}

		enteredBackoff := make(chan struct{}, 1)
		go func() {
			<-enteredBackoff
			cancel()
		}()

		// The wait is an hour, so only the cancel can end it: if Retry did not
		// stop waiting on ctx.Done, the test would hang into go test -timeout,
		// which prints every goroutine's stack. No elapsed-time bound is
		// asserted (TXE-9750): a loaded runner is slow without any defect.
		policy := &signalingRetryPolicy{
			interval:       time.Hour,
			enteredBackoff: enteredBackoff,
		}
		err := Retry(ctx, op, policy, nil)

		assert.Equal(t, context.Canceled, err)
		assert.Equal(t, 1, attempts)
	})

	t.Run("RetriesExhausted", func(t *testing.T) {
		// Operation never succeeds, retries exhausted
		attempts := 0
		testErr := errors.New("test error")
		op := func(_ context.Context) error {
			attempts++
			return testErr
		}

		policy := NewConstantBackoffPolicy(10 * time.Millisecond)
		policy.MaxRetries = 3
		err := Retry(context.Background(), op, policy, nil)

		assert.Equal(t, testErr, err) // Should return original error
		assert.Equal(t, 4, attempts)  // Initial + 3 retries
	})

	t.Run("NilIsRetriableFunc", func(t *testing.T) {
		// When isRetriable is nil, all errors should be retriable
		attempts := 0
		op := func(_ context.Context) error {
			attempts++
			if attempts < 3 {
				return errors.New("any error")
			}
			return nil
		}

		policy := NewConstantBackoffPolicy(10 * time.Millisecond)
		err := Retry(context.Background(), op, policy, nil)

		assert.NoError(t, err)
		assert.Equal(t, 3, attempts)
	})

	t.Run("ExponentialBackoffWithJitter", func(t *testing.T) {
		// Test with exponential backoff and jitter
		attempts := int32(0)
		op := func(_ context.Context) error {
			atomic.AddInt32(&attempts, 1)
			if atomic.LoadInt32(&attempts) < 3 {
				return errors.New("retry me")
			}
			return nil
		}

		basePolicy := NewExponentialBackoffPolicy(10 * time.Millisecond)
		basePolicy.MaxInterval = 100 * time.Millisecond
		policy := &recordingRetryPolicy{inner: WithJitter(basePolicy, FullJitter)}

		err := Retry(context.Background(), op, policy, nil)

		assert.NoError(t, err)
		assert.Equal(t, int32(3), atomic.LoadInt32(&attempts))
		// The outcome, not the time taken (TXE-9750): Retry asked the policy
		// for one wait before each retry, with the retry counts in order, and
		// each wait is inside the full-jitter bound [0, base], where base is
		// the exponential policy's own interval for that count.
		if assert.Len(t, policy.calls, 2) {
			for i, call := range policy.calls {
				assert.Equal(t, i, call.retryCount, "the retry count Retry passed")
				base, baseErr := basePolicy.ComputeNextInterval(call.retryCount, 0, nil)
				assert.NoError(t, baseErr)
				assert.GreaterOrEqual(t, call.interval, time.Duration(0), "retry %d", i)
				assert.LessOrEqual(t, call.interval, base, "retry %d: full jitter stays at or under the base interval", i)
			}
		}
	})
}

// recordingRetryPolicy wraps a policy and records each interval it returns,
// with the retry count it was asked for.
type recordingRetryPolicy struct {
	inner RetryPolicy
	calls []recordedInterval
}

type recordedInterval struct {
	retryCount int
	interval   time.Duration
}

func (p *recordingRetryPolicy) ComputeNextInterval(retryCount int, elapsed time.Duration, err error) (time.Duration, error) {
	interval, computeErr := p.inner.ComputeNextInterval(retryCount, elapsed, err)
	if computeErr == nil {
		p.calls = append(p.calls, recordedInterval{retryCount: retryCount, interval: interval})
	}
	return interval, computeErr
}

type signalingRetryPolicy struct {
	interval       time.Duration
	enteredBackoff chan<- struct{}
}

func (p *signalingRetryPolicy) ComputeNextInterval(_ int, _ time.Duration, _ error) (time.Duration, error) {
	select {
	case p.enteredBackoff <- struct{}{}:
	default:
	}
	return p.interval, nil
}

func TestRetryFailureLogLevelOverride(t *testing.T) {
	runRetryExhausted := func(ctx context.Context) {
		policy := NewConstantBackoffPolicy(time.Millisecond)
		policy.MaxRetries = 1
		_ = Retry(ctx, func(context.Context) error {
			return errors.New("boom")
		}, policy, nil)
	}

	t.Run("DefaultWarnRemainsVisible", func(t *testing.T) {
		var buf bytes.Buffer
		ctx := logger.WithLogger(context.Background(), logger.NewLogger(
			logger.WithFormat("text"),
			logger.WithWriter(&buf),
			logger.WithQuiet(),
		))

		runRetryExhausted(ctx)

		assert.Contains(t, buf.String(), "Retry attempts exhausted")
	})

	t.Run("DebugOverrideSuppressesFailureLogOutsideDebugMode", func(t *testing.T) {
		var buf bytes.Buffer
		ctx := logger.WithLogger(context.Background(), logger.NewLogger(
			logger.WithFormat("text"),
			logger.WithWriter(&buf),
			logger.WithQuiet(),
		))
		ctx = WithRetryFailureLogLevel(ctx, slog.LevelDebug)

		runRetryExhausted(ctx)

		assert.NotContains(t, buf.String(), "Retry attempts exhausted")
	})

	t.Run("DebugOverrideStillLogsInDebugMode", func(t *testing.T) {
		var buf bytes.Buffer
		ctx := logger.WithLogger(context.Background(), logger.NewLogger(
			logger.WithDebug(),
			logger.WithFormat("text"),
			logger.WithWriter(&buf),
			logger.WithQuiet(),
		))
		ctx = WithRetryFailureLogLevel(ctx, slog.LevelDebug)

		runRetryExhausted(ctx)

		assert.True(t, strings.Contains(buf.String(), "Retry attempts exhausted"))
	})
}
