package neonapiratelimiter

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ptypes "github.com/traefik/paerser/types"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
)

func TestNewRetryRoundTripper(t *testing.T) {
	testCases := []struct {
		desc     string
		config   *dynamic.NeonAPIRateLimitRetry
		expected *retryRoundTripper
	}{
		{
			desc: "defaults",
			expected: &retryRoundTripper{
				maxAttempts:     4,
				initialInterval: 100 * time.Millisecond,
				maxInterval:     5 * time.Second,
			},
		},
		{
			desc: "custom values",
			config: &dynamic.NeonAPIRateLimitRetry{
				MaxAttempts:     5,
				InitialInterval: ptypes.Duration(200 * time.Millisecond),
				MaxInterval:     ptypes.Duration(2 * time.Second),
				AttemptTimeout:  ptypes.Duration(3 * time.Second),
			},
			expected: &retryRoundTripper{
				maxAttempts:     5,
				initialInterval: 200 * time.Millisecond,
				maxInterval:     2 * time.Second,
				attemptTimeout:  3 * time.Second,
			},
		},
		{
			desc: "invalid values",
			config: &dynamic.NeonAPIRateLimitRetry{
				MaxAttempts:     -1,
				InitialInterval: ptypes.Duration(-time.Second),
				MaxInterval:     ptypes.Duration(-time.Second),
				AttemptTimeout:  ptypes.Duration(-time.Second),
			},
			expected: &retryRoundTripper{
				maxAttempts: 1,
			},
		},
		{
			desc: "maximum interval below the initial interval",
			config: &dynamic.NeonAPIRateLimitRetry{
				MaxAttempts:     3,
				InitialInterval: ptypes.Duration(2 * time.Second),
				MaxInterval:     ptypes.Duration(time.Second),
			},
			expected: &retryRoundTripper{
				maxAttempts:     3,
				initialInterval: 2 * time.Second,
				maxInterval:     2 * time.Second,
			},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, test.expected, newRetryRoundTripper(nil, test.config))
		})
	}
}

func TestRetryRoundTripper_statusCodes(t *testing.T) {
	testCases := []struct {
		desc             string
		maxAttempts      int
		statusCodes      []int
		expectedStatus   int
		expectedAttempts int
	}{
		{
			desc:             "success",
			statusCodes:      []int{http.StatusOK},
			expectedStatus:   http.StatusOK,
			expectedAttempts: 1,
		},
		{
			desc:             "request timeout",
			statusCodes:      []int{http.StatusRequestTimeout, http.StatusOK},
			expectedStatus:   http.StatusOK,
			expectedAttempts: 2,
		},
		{
			desc:             "too many requests",
			statusCodes:      []int{http.StatusTooManyRequests, http.StatusOK},
			expectedStatus:   http.StatusOK,
			expectedAttempts: 2,
		},
		{
			desc:             "server errors",
			statusCodes:      []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusOK},
			expectedStatus:   http.StatusOK,
			expectedAttempts: 3,
		},
		{
			desc:             "unavailable server",
			statusCodes:      []int{http.StatusServiceUnavailable, http.StatusGatewayTimeout, http.StatusOK},
			expectedStatus:   http.StatusOK,
			expectedAttempts: 3,
		},
		{
			desc:             "attempts exhausted",
			statusCodes:      []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable},
			expectedStatus:   http.StatusServiceUnavailable,
			expectedAttempts: 3,
		},
		{
			desc:             "retries disabled",
			maxAttempts:      1,
			statusCodes:      []int{http.StatusServiceUnavailable},
			expectedStatus:   http.StatusServiceUnavailable,
			expectedAttempts: 1,
		},
		{
			desc:             "unauthorized",
			statusCodes:      []int{http.StatusUnauthorized},
			expectedStatus:   http.StatusUnauthorized,
			expectedAttempts: 1,
		},
		{
			desc:             "not found",
			statusCodes:      []int{http.StatusNotFound},
			expectedStatus:   http.StatusNotFound,
			expectedAttempts: 1,
		},
		{
			desc:             "not implemented",
			statusCodes:      []int{http.StatusNotImplemented},
			expectedStatus:   http.StatusNotImplemented,
			expectedAttempts: 1,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			var bodies []*testBody
			var resendCounts []int
			next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				resendCount, _ := req.Context().Value(resendCountKey{}).(int)
				resendCounts = append(resendCounts, resendCount)

				body := &testBody{Reader: strings.NewReader("body")}
				bodies = append(bodies, body)
				return &http.Response{StatusCode: test.statusCodes[len(bodies)-1], Header: http.Header{}, Body: body}, nil
			})

			config := newTestRetryConfig()
			if test.maxAttempts > 0 {
				config.MaxAttempts = test.maxAttempts
			}

			resp, err := newRetryRoundTripper(next, config).RoundTrip(newTestRequest(http.MethodGet, "/"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = resp.Body.Close() })

			assert.Equal(t, test.expectedStatus, resp.StatusCode)
			require.Len(t, bodies, test.expectedAttempts)
			for i, body := range bodies {
				assert.Equal(t, i < len(bodies)-1, body.closed.Load())
				assert.Equal(t, i, resendCounts[i])
			}
		})
	}
}

func TestRetryRoundTripper_errors(t *testing.T) {
	testCases := []struct {
		desc             string
		err              error
		expectedAttempts int
	}{
		{
			desc:             "connection refused",
			err:              &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)},
			expectedAttempts: 3,
		},
		{
			desc:             "connection reset",
			err:              &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)},
			expectedAttempts: 3,
		},
		{
			desc:             "broken pipe",
			err:              &net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("write", syscall.EPIPE)},
			expectedAttempts: 3,
		},
		{
			desc:             "connection closed",
			err:              io.EOF,
			expectedAttempts: 3,
		},
		{
			desc:             "connection closed while reading",
			err:              io.ErrUnexpectedEOF,
			expectedAttempts: 3,
		},
		{
			desc:             "attempt timeout",
			err:              context.DeadlineExceeded,
			expectedAttempts: 3,
		},
		{
			desc:             "temporary DNS failure",
			err:              &net.DNSError{Err: "server misbehaving", Name: "test.localhost", IsTemporary: true},
			expectedAttempts: 3,
		},
		{
			desc:             "unknown host",
			err:              &net.DNSError{Err: "no such host", Name: "test.localhost", IsNotFound: true},
			expectedAttempts: 1,
		},
		{
			desc:             "certificate verification error",
			err:              &tls.CertificateVerificationError{Err: errors.New("unknown authority")},
			expectedAttempts: 1,
		},
		{
			desc:             "canceled request",
			err:              context.Canceled,
			expectedAttempts: 1,
		},
		{
			desc:             "unknown error",
			err:              errors.New("malformed HTTP response"),
			expectedAttempts: 1,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			var attempts int
			next := roundTripFunc(func(*http.Request) (*http.Response, error) {
				attempts++
				return nil, test.err
			})

			resp, err := newRetryRoundTripper(next, newTestRetryConfig()).RoundTrip(newTestRequest(http.MethodGet, "/"))
			if resp != nil {
				_ = resp.Body.Close()
			}

			require.ErrorIs(t, err, test.err)
			assert.Equal(t, test.expectedAttempts, attempts)
		})
	}
}

func TestRetryRoundTripper_requestBody(t *testing.T) {
	testCases := []struct {
		desc             string
		method           string
		body             func() io.Reader
		trailer          http.Header
		expectedAttempts int
	}{
		{
			desc:             "idempotent method with a resendable body",
			method:           http.MethodPut,
			body:             func() io.Reader { return strings.NewReader("payload") },
			expectedAttempts: 3,
		},
		{
			desc:             "idempotent method with a body that cannot be resent",
			method:           http.MethodPut,
			body:             func() io.Reader { return io.MultiReader(strings.NewReader("payload")) },
			expectedAttempts: 1,
		},
		{
			desc:             "idempotent method with trailers",
			method:           http.MethodPut,
			body:             func() io.Reader { return strings.NewReader("payload") },
			trailer:          http.Header{"X-Checksum": nil},
			expectedAttempts: 1,
		},
		{
			desc:             "non idempotent method",
			method:           http.MethodPost,
			body:             func() io.Reader { return strings.NewReader("payload") },
			expectedAttempts: 1,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			var payloads []string
			next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				payload, err := io.ReadAll(req.Body)
				if err != nil {
					return nil, err
				}
				payloads = append(payloads, string(payload))
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: http.NoBody}, nil
			})

			req, err := http.NewRequestWithContext(t.Context(), test.method, "http://test.localhost", test.body())
			require.NoError(t, err)
			req.Trailer = test.trailer

			resp, err := newRetryRoundTripper(next, newTestRetryConfig()).RoundTrip(req)
			require.NoError(t, err)
			_ = resp.Body.Close()

			assert.Len(t, payloads, test.expectedAttempts)
			for _, payload := range payloads {
				assert.Equal(t, "payload", payload)
			}
		})
	}
}

func TestRetryRoundTripper_replayBodyError(t *testing.T) {
	next := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: http.NoBody}, nil
	})

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "http://test.localhost", strings.NewReader("payload"))
	require.NoError(t, err)
	errGetBody := errors.New("body already consumed")
	req.GetBody = func() (io.ReadCloser, error) { return nil, errGetBody }

	resp, err := newRetryRoundTripper(next, newTestRetryConfig()).RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}

	require.ErrorIs(t, err, errGetBody)
	assert.EqualError(t, err, "replaying the request body: body already consumed")
}

func TestRetryRoundTripper_stopsRetrying(t *testing.T) {
	testCases := []struct {
		desc       string
		retryAfter string
		timeout    time.Duration
	}{
		{
			desc:       "retry after above the maximum interval",
			retryAfter: "5",
		},
		{
			desc:    "no time left before the deadline",
			timeout: 20 * time.Millisecond,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			var bodies []*testBody
			next := roundTripFunc(func(*http.Request) (*http.Response, error) {
				body := &testBody{Reader: strings.NewReader("unavailable")}
				bodies = append(bodies, body)
				header := http.Header{}
				if test.retryAfter != "" {
					header.Set("Retry-After", test.retryAfter)
				}
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: header, Body: body}, nil
			})

			config := newTestRetryConfig()
			config.InitialInterval = ptypes.Duration(time.Second)
			config.MaxInterval = ptypes.Duration(time.Second)

			ctx := t.Context()
			if test.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, test.timeout)
				t.Cleanup(cancel)
			}

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://test.localhost", nil)
			require.NoError(t, err)

			resp, err := newRetryRoundTripper(next, config).RoundTrip(req)
			require.NoError(t, err)
			t.Cleanup(func() { _ = resp.Body.Close() })

			// The last response is returned unread, without waiting.
			require.Len(t, bodies, 1)
			assert.False(t, bodies[0].closed.Load())
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
			assert.Equal(t, "unavailable", string(body))
		})
	}
}

func TestRetryRoundTripper_closeIdleConnections(t *testing.T) {
	transport := &idleConnectionsTransport{}
	client := &http.Client{Transport: newRetryRoundTripper(&tracingRoundTripper{next: transport}, nil)}

	client.CloseIdleConnections()

	assert.True(t, transport.closed.Load())
}

func TestRetryRoundTripper_canceledDuringBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())

	var attempts atomic.Int32
	next := roundTripFunc(func(*http.Request) (*http.Response, error) {
		// The request is canceled while waiting before the next attempt.
		if attempts.Add(1) == 1 {
			time.AfterFunc(10*time.Millisecond, cancel)
		}
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: http.NoBody}, nil
	})

	config := newTestRetryConfig()
	config.InitialInterval = ptypes.Duration(time.Hour)
	config.MaxInterval = ptypes.Duration(time.Hour)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://test.localhost", nil)
	require.NoError(t, err)

	resp, err := newRetryRoundTripper(next, config).RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}

	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, int32(1), attempts.Load())
}

func TestRetryRoundTripper_attemptTimeout(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if attempts.Add(1) == 1 {
			<-req.Context().Done()
			return
		}
		_, _ = rw.Write([]byte("verified"))
	}))
	t.Cleanup(server.Close)

	config := newTestRetryConfig()
	config.AttemptTimeout = ptypes.Duration(50 * time.Millisecond)

	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	resp, err := newRetryRoundTripper(transport, config).RoundTrip(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })

	// The body is read after the attempt returned, within its timeout context.
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "verified", string(body))
	assert.Equal(t, int32(2), attempts.Load())
}

func TestRetryRoundTripper_backoff(t *testing.T) {
	testCases := []struct {
		desc    string
		attempt int
		minimum time.Duration
		maximum time.Duration
	}{
		{
			desc:    "first retry",
			attempt: 0,
			minimum: 50 * time.Millisecond,
			maximum: 100 * time.Millisecond,
		},
		{
			desc:    "second retry",
			attempt: 1,
			minimum: 100 * time.Millisecond,
			maximum: 200 * time.Millisecond,
		},
		{
			desc:    "fourth retry",
			attempt: 3,
			minimum: 400 * time.Millisecond,
			maximum: 800 * time.Millisecond,
		},
		{
			desc:    "maximum interval",
			attempt: 4,
			minimum: 500 * time.Millisecond,
			maximum: time.Second,
		},
		{
			desc:    "maximum interval after many retries",
			attempt: 100,
			minimum: 500 * time.Millisecond,
			maximum: time.Second,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			r := newBackoffTestRoundTripper()
			for range 100 {
				delay := r.backoff(test.attempt)
				assert.GreaterOrEqual(t, delay, test.minimum)
				assert.LessOrEqual(t, delay, test.maximum)
			}
		})
	}
}

func TestRetryRoundTripper_retryDelay(t *testing.T) {
	testCases := []struct {
		desc       string
		retryAfter string
		timeout    time.Duration
		minimum    time.Duration
		maximum    time.Duration
		expectedOk bool
	}{
		{
			desc:       "backoff",
			minimum:    50 * time.Millisecond,
			maximum:    100 * time.Millisecond,
			expectedOk: true,
		},
		{
			desc:       "retry after below the backoff",
			retryAfter: "0",
			minimum:    50 * time.Millisecond,
			maximum:    100 * time.Millisecond,
			expectedOk: true,
		},
		{
			desc:       "retry after above the backoff",
			retryAfter: " 1 ",
			minimum:    time.Second,
			maximum:    time.Second,
			expectedOk: true,
		},
		{
			desc:       "retry after above the maximum interval",
			retryAfter: "5",
		},
		{
			desc:       "retry after out of range",
			retryAfter: "99999999999999999999",
		},
		{
			desc:       "invalid retry after",
			retryAfter: "soon",
			minimum:    50 * time.Millisecond,
			maximum:    100 * time.Millisecond,
			expectedOk: true,
		},
		{
			desc:    "deadline before the backoff",
			timeout: 10 * time.Millisecond,
		},
		{
			desc:       "deadline after the backoff",
			timeout:    time.Hour,
			minimum:    50 * time.Millisecond,
			maximum:    100 * time.Millisecond,
			expectedOk: true,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			if test.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, test.timeout)
				t.Cleanup(cancel)
			}

			resp := &http.Response{Header: http.Header{}}
			if test.retryAfter != "" {
				resp.Header.Set("Retry-After", test.retryAfter)
			}

			r := newBackoffTestRoundTripper()
			for range 100 {
				delay, ok := r.retryDelay(ctx, 0, resp)
				require.Equal(t, test.expectedOk, ok)
				assert.GreaterOrEqual(t, delay, test.minimum)
				assert.LessOrEqual(t, delay, test.maximum)
			}
		})
	}
}

func TestParseRetryAfter(t *testing.T) {
	testCases := []struct {
		desc     string
		value    string
		expected time.Duration
		ok       bool
	}{
		{
			desc: "empty",
		},
		{
			desc:     "seconds",
			value:    "3",
			expected: 3 * time.Second,
			ok:       true,
		},
		{
			desc:  "negative seconds",
			value: "-3",
		},
		{
			desc:     "seconds with spaces",
			value:    " 3 ",
			expected: 3 * time.Second,
			ok:       true,
		},
		{
			desc:     "seconds overflowing the duration",
			value:    "9223372036854775807",
			expected: math.MaxInt64,
			ok:       true,
		},
		{
			desc:     "seconds out of range",
			value:    "99999999999999999999",
			expected: math.MaxInt64,
			ok:       true,
		},
		{
			desc:     "past date",
			value:    time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat),
			expected: 0,
			ok:       true,
		},
		{
			desc:  "invalid",
			value: "soon",
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			delay, ok := parseRetryAfter(test.value)
			assert.Equal(t, test.ok, ok)
			assert.Equal(t, test.expected, delay)
		})
	}
}

func TestParseRetryAfter_futureDate(t *testing.T) {
	delay, ok := parseRetryAfter(time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))

	assert.True(t, ok)
	assert.InDelta(t, time.Hour.Seconds(), delay.Seconds(), 2)
}

// newTestRetryConfig returns a retry configuration with short intervals, to keep the tests fast,
// independent of the defaults.
func newTestRetryConfig() *dynamic.NeonAPIRateLimitRetry {
	return &dynamic.NeonAPIRateLimitRetry{
		MaxAttempts:     3,
		InitialInterval: ptypes.Duration(time.Millisecond),
		MaxInterval:     ptypes.Duration(time.Millisecond),
	}
}

// newBackoffTestRoundTripper returns a round tripper with fixed intervals, so that the backoff tests
// do not depend on the defaults.
func newBackoffTestRoundTripper() *retryRoundTripper {
	return newRetryRoundTripper(nil, &dynamic.NeonAPIRateLimitRetry{
		MaxAttempts:     3,
		InitialInterval: ptypes.Duration(100 * time.Millisecond),
		MaxInterval:     ptypes.Duration(time.Second),
	})
}

type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type idleConnectionsTransport struct {
	closed atomic.Bool
}

func (t *idleConnectionsTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("not implemented")
}

func (t *idleConnectionsTransport) CloseIdleConnections() {
	t.closed.Store(true)
}

type testBody struct {
	io.Reader

	closed atomic.Bool
}

func (b *testBody) Close() error {
	b.closed.Store(true)
	return nil
}
