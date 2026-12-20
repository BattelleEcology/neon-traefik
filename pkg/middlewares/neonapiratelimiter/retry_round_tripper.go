package neonapiratelimiter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
)

// resendCountKey holds the number of times a request has been resent, for the tracing of each
// attempt.
type resendCountKey struct{}

// retryRoundTripper retries the idempotent requests failing with a transient error, with an
// exponential backoff.
type retryRoundTripper struct {
	next            http.RoundTripper
	maxAttempts     int
	initialInterval time.Duration
	maxInterval     time.Duration
	attemptTimeout  time.Duration
}

func newRetryRoundTripper(
	next http.RoundTripper,
	config *dynamic.NeonAPIRateLimitRetry,
) *retryRoundTripper {
	if config == nil {
		config = &dynamic.NeonAPIRateLimitRetry{}
		config.SetDefaults()
	}
	initialInterval := max(time.Duration(config.InitialInterval), 0)
	return &retryRoundTripper{
		next:            next,
		maxAttempts:     max(config.MaxAttempts, 1),
		initialInterval: initialInterval,
		maxInterval:     max(time.Duration(config.MaxInterval), initialInterval),
		attemptTimeout:  max(time.Duration(config.AttemptTimeout), 0),
	}
}

// RoundTrip implements http.RoundTripper.
// It returns the last response or error once the attempts are exhausted, or when the next attempt
// cannot happen in time.
func (r *retryRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// The trailers of a request are not resent, as they are set while its body is read.
	if r.maxAttempts == 1 ||
		!isIdempotent(req.Method) ||
		!canResendBody(req) ||
		req.Trailer != nil {
		return r.roundTripAttempt(req, 0)
	}
	ctx := req.Context()
	for attempt := 0; ; attempt++ {
		attemptReq := req
		if attempt > 0 && req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				return nil, fmt.Errorf("replaying the request body: %w", err)
			}
			attemptReq = req.Clone(ctx)
			attemptReq.Body = body
		}
		resp, err := r.roundTripAttempt(attemptReq, attempt)
		if attempt+1 == r.maxAttempts || !shouldRetry(ctx, resp, err) {
			return resp, err
		}
		delay, ok := r.retryDelay(ctx, attempt, resp)
		if !ok {
			// The response is returned unread, as the next attempt cannot happen in time.
			return resp, err
		}
		event := log.Ctx(ctx).Debug().Err(err).Int("attempt", attempt+1).Dur("delay", delay)
		if resp != nil {
			event = event.Int("statusCode", resp.StatusCode)
			// The body is closed unread, so that a stalled body cannot delay the next attempt.
			_ = resp.Body.Close()
		}
		event.Msg("Retrying the request")
		if err := wait(ctx, delay); err != nil {
			return nil, err
		}
	}
}

// CloseIdleConnections closes the idle connections of the wrapped RoundTripper, as http.Client
// only reaches the RoundTripper it holds.
func (r *retryRoundTripper) CloseIdleConnections() {
	closeIdleConnections(r.next)
}

// roundTripAttempt sends an attempt of the request, within the attempt timeout if any.
func (r *retryRoundTripper) roundTripAttempt(
	req *http.Request,
	attempt int,
) (*http.Response, error) {
	ctx := req.Context()
	if attempt > 0 {
		ctx = context.WithValue(ctx, resendCountKey{}, attempt)
	}
	if r.attemptTimeout == 0 {
		return r.next.RoundTrip(req.WithContext(ctx))
	}
	ctx, cancel := context.WithTimeout(ctx, r.attemptTimeout)
	resp, err := r.next.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	// Reading the body still depends on the attempt context, which is canceled once the body is
	// closed.
	resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

// retryDelay returns the wait time before the attempt following the given one, and whether that
// attempt can happen: the Retry-After response header delays it, and a wait longer than the maximum
// interval, or than the time left before the request deadline, stops the retries.
func (r *retryRoundTripper) retryDelay(
	ctx context.Context,
	attempt int,
	resp *http.Response,
) (time.Duration, bool) {
	delay := r.backoff(attempt)
	if resp != nil {
		if retryAfter, ok := parseRetryAfter(resp.Header.Get("Retry-After")); ok {
			delay = max(delay, retryAfter)
		}
	}
	if delay > r.maxInterval {
		return 0, false
	}
	if deadline, ok := ctx.Deadline(); ok && delay >= time.Until(deadline) {
		return 0, false
	}
	return delay, true
}

// backoff returns the exponential backoff before the attempt following the given one, with a random
// jitter, so that the instances retrying at the same time spread their attempts, while still
// waiting at least half of the interval.
func (r *retryRoundTripper) backoff(attempt int) time.Duration {
	interval := r.initialInterval
	for range attempt {
		if interval > r.maxInterval/2 {
			interval = r.maxInterval
			break
		}
		interval *= 2
	}
	return interval/2 + rand.N(interval/2+1)
}

// shouldRetry reports whether an attempt failed transiently, while the caller is still waiting for
// the response.
func shouldRetry(ctx context.Context, resp *http.Response, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	if err != nil {
		return isTransientError(err)
	}
	switch resp.StatusCode {
	case http.StatusRequestTimeout,
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// isTransientError reports whether the error is a transient network failure, which retrying can
// overcome, rather than a permanent one, such as an unknown host or an invalid certificate.
func isTransientError(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	var netErr net.Error
	var dnsErr *net.DNSError
	return (errors.As(err, &netErr) && netErr.Timeout()) ||
		(errors.As(err, &dnsErr) && dnsErr.IsTemporary) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE)
}

// isIdempotent reports whether the method is idempotent, as defined by RFC 9110, so that resending
// the request cannot apply its effect twice.
func isIdempotent(method string) bool {
	switch method {
	case "",
		http.MethodGet,
		http.MethodHead,
		http.MethodOptions,
		http.MethodTrace,
		http.MethodPut,
		http.MethodDelete:
		return true
	default:
		return false
	}
}

// canResendBody reports whether the body of the request can be sent again.
func canResendBody(req *http.Request) bool {
	return req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
}

// parseRetryAfter parses a Retry-After header value, given either in seconds or as an HTTP date, a
// delay too long to be represented being the longest duration.
func parseRetryAfter(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	seconds, err := strconv.ParseUint(value, 10, 64)
	if errors.Is(err, strconv.ErrRange) ||
		(err == nil && seconds > uint64(math.MaxInt64/time.Second)) {
		return math.MaxInt64, true
	}
	if err == nil {
		return time.Duration(seconds) * time.Second, true
	}
	if date, err := http.ParseTime(value); err == nil {
		return max(time.Until(date), 0), true
	}
	return 0, false
}

// wait waits for the given delay, unless the context is done first.
func wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// closeIdleConnections closes the idle connections of the RoundTripper, when it supports it.
func closeIdleConnections(rt http.RoundTripper) {
	if closer, ok := rt.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// cancelOnCloseBody cancels the context of an attempt once its response body is closed.
type cancelOnCloseBody struct {
	io.ReadCloser

	cancel context.CancelFunc
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}
