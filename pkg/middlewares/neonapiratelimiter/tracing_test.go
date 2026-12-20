package neonapiratelimiter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/middlewares/observability"
	"github.com/traefik/traefik/v3/pkg/observability/tracing"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"
	"go.opentelemetry.io/otel/trace"
)

func TestTracingRoundTripper(t *testing.T) {
	previous := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { otel.SetTextMapPropagator(previous) })

	var mu sync.Mutex
	var traceparents []string
	statusCodes := []int{http.StatusServiceUnavailable, http.StatusOK}
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		traceparents = append(traceparents, req.Header.Get("Traceparent"))
		rw.WriteHeader(statusCodes[len(traceparents)-1])
	}))
	t.Cleanup(server.Close)

	ctx, routerSpan, recorder := newTracingContext(t, true)
	client := newTestTracingClient(t)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/test-endpoint", nil)
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	spans := recorder.Ended()
	require.Len(t, spans, 2)
	for i, span := range spans {
		assert.Equal(t, "AuthRequest", span.Name())
		assert.Equal(t, trace.SpanKindClient, span.SpanKind())
		assert.Equal(t, routerSpan.SpanContext().SpanID(), span.Parent().SpanID())
		// Each attempt propagates its own span to the auth service.
		traceparent := fmt.Sprintf("00-%s-%s-01", span.SpanContext().TraceID(), span.SpanContext().SpanID())
		assert.Equal(t, traceparent, traceparents[i])
	}

	attributes := spanAttributes(spans[0])
	assert.Equal(t, int64(http.StatusServiceUnavailable), attributes[semconv.HTTPResponseStatusCodeKey].AsInt64())
	assert.NotContains(t, attributes, semconv.HTTPRequestResendCountKey)
	assert.Equal(t, codes.Error, spans[0].Status().Code)

	attributes = spanAttributes(spans[1])
	assert.Equal(t, int64(http.StatusOK), attributes[semconv.HTTPResponseStatusCodeKey].AsInt64())
	assert.Equal(t, int64(1), attributes[semconv.HTTPRequestResendCountKey].AsInt64())
	assert.Equal(t, codes.Unset, spans[1].Status().Code)
}

func TestTracingRoundTripper_sensitiveHeaders(t *testing.T) {
	token := tokenWithScope("test-rate-limited")(t)

	var receivedToken string
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		receivedToken = req.Header.Get(testTokenHeader)
		rw.Header().Set(testTokenHeader, token)
		rw.Header().Add("Set-Cookie", "session=test-session-value")
		rw.Header().Set("X-Request-Id", "request-id")
		rw.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	ctx, _, recorder := newCapturingTracingContext(t,
		[]string{testTokenHeader, "Authorization", "Cookie", "X-Request-Id"},
		[]string{testTokenHeader, "Set-Cookie", "X-Request-Id"},
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set(testTokenHeader, token)
	req.Header.Set("Authorization", "Bearer test-bearer-value")
	req.Header.Set("Cookie", "session=test-session-value")
	req.Header.Set("X-Request-Id", "request-id")

	resp, err := newTestTracingClient(t).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	// Only the captured headers are redacted.
	assert.Equal(t, token, receivedToken)
	assert.Equal(t, token, resp.Header.Get(testTokenHeader))

	spans := recorder.Ended()
	require.Len(t, spans, 1)
	attributes := spanAttributes(spans[0])
	tokenHeader := strings.ToLower(testTokenHeader)
	assert.Equal(t, []string{"REDACTED"}, attributes[attribute.Key("http.request.header."+tokenHeader)].AsStringSlice())
	assert.Equal(t, []string{"REDACTED"}, attributes["http.request.header.authorization"].AsStringSlice())
	assert.Equal(t, []string{"REDACTED"}, attributes["http.request.header.cookie"].AsStringSlice())
	assert.Equal(t, []string{"request-id"}, attributes["http.request.header.x-request-id"].AsStringSlice())
	assert.Equal(t, []string{"REDACTED"}, attributes[attribute.Key("http.response.header."+tokenHeader)].AsStringSlice())
	assert.Equal(t, []string{"REDACTED"}, attributes["http.response.header.set-cookie"].AsStringSlice())
	assert.Equal(t, []string{"request-id"}, attributes["http.response.header.x-request-id"].AsStringSlice())
	assertNoSensitiveData(t, spans, token, "test-bearer-value", "test-session-value")
}

func TestTracingRoundTripper_error(t *testing.T) {
	ctx, _, recorder := newTracingContext(t, true)
	token := tokenWithScope("test-rate-limited")(t)

	// The error echoes the token, to check that it is redacted from the span.
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("connection refused for %s", req.Header.Get(testTokenHeader))
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://test.localhost/test-endpoint", nil)
	require.NoError(t, err)
	req.Header.Set(testTokenHeader, token)

	rt := &tracingRoundTripper{next: next, sensitiveHeaders: sensitiveHeaders(testTokenHeader)}
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.EqualError(t, err, "connection refused for "+token)

	spans := recorder.Ended()
	require.Len(t, spans, 1)
	assert.Equal(t, codes.Error, spans[0].Status().Code)
	assert.Equal(t, "connection refused for REDACTED", spans[0].Status().Description)
	require.Len(t, spans[0].Events(), 1)
	assert.Equal(t, "exception", spans[0].Events()[0].Name)
	assertNoSensitiveData(t, spans, token)
}

func TestFetchVerifyToken_errorRedaction(t *testing.T) {
	rl, _ := newTestRateLimiter(t, newTestConfig("http://test.localhost"))
	token := tokenWithScope("test-rate-limited")(t)

	// The error echoes the token, to check that it is redacted from the logs.
	rl.httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("connection refused for %s", req.Header.Get(testTokenHeader))
	})}

	var logs bytes.Buffer
	logger := zerolog.New(&logs)

	assert.False(t, rl.fetchVerifyToken(t.Context(), token, &logger))
	assert.Contains(t, logs.String(), "REDACTED")
	assert.NotContains(t, logs.String(), token)
}

func TestTracingRoundTripper_notTraced(t *testing.T) {
	testCases := []struct {
		desc   string
		traced bool
	}{
		{
			desc: "no tracer",
		},
		{
			desc:   "tracing disabled for the router",
			traced: true,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			var recorder *tracetest.SpanRecorder
			if test.traced {
				ctx, _, recorder = newTracingContext(t, false)
			}

			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				rw.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(server.Close)

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
			require.NoError(t, err)

			resp, err := newTestTracingClient(t).Do(req)
			require.NoError(t, err)
			_ = resp.Body.Close()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
			if recorder != nil {
				assert.Empty(t, recorder.Ended())
			}
		})
	}
}

func TestTracingRedis(t *testing.T) {
	errRedis := errors.New("connection refused")
	get := func(ctx context.Context, client neonRateLimiterRedisInterface) error {
		return client.Get(ctx, "traefik:token:test-key").Err()
	}
	set := func(ctx context.Context, client neonRateLimiterRedisInterface) error {
		return client.Set(ctx, "traefik:token:test-key", redisVerifiedTokenValue, 0).Err()
	}
	throttle := func(ctx context.Context, client neonRateLimiterRedisInterface) error {
		_, err := doThrottle(ctx, client, "traefik:throttle:test-key", 1, 1, 1, 1)
		return err
	}

	testCases := []struct {
		desc                string
		run                 func(ctx context.Context, client neonRateLimiterRedisInterface) error
		redisErr            error
		echoKey             bool
		expectedErr         error
		expectedOperation   string
		expectedStatus      codes.Code
		expectedDescription string
	}{
		{
			desc:              "cache miss",
			run:               get,
			expectedErr:       redis.Nil,
			expectedOperation: "GET",
			expectedStatus:    codes.Unset,
		},
		{
			desc:                "lookup failure",
			run:                 get,
			redisErr:            errRedis,
			expectedErr:         errRedis,
			expectedOperation:   "GET",
			expectedStatus:      codes.Error,
			expectedDescription: "connection refused",
		},
		{
			desc:                "lookup failure echoing the key",
			run:                 get,
			redisErr:            errRedis,
			echoKey:             true,
			expectedErr:         errRedis,
			expectedOperation:   "GET",
			expectedStatus:      codes.Error,
			expectedDescription: "connection refused: REDACTED",
		},
		{
			desc:              "set",
			run:               set,
			expectedOperation: "SET",
			expectedStatus:    codes.Unset,
		},
		{
			desc:                "set failure echoing the key",
			run:                 set,
			redisErr:            errRedis,
			echoKey:             true,
			expectedErr:         errRedis,
			expectedOperation:   "SET",
			expectedStatus:      codes.Error,
			expectedDescription: "connection refused: REDACTED",
		},
		{
			desc:              "throttle",
			run:               throttle,
			expectedOperation: "CL.THROTTLE",
			expectedStatus:    codes.Unset,
		},
		{
			desc:                "throttle failure echoing the key",
			run:                 throttle,
			redisErr:            errRedis,
			echoKey:             true,
			expectedErr:         errRedis,
			expectedOperation:   "CL.THROTTLE",
			expectedStatus:      codes.Error,
			expectedDescription: "connection refused: REDACTED",
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			ctx, routerSpan, recorder := newTracingContext(t, true)

			redisMock := newMockRedis()
			redisMock.getErr = test.redisErr
			redisMock.setErr = test.redisErr
			redisMock.throttleErr = test.redisErr
			redisMock.echoKey = test.echoKey
			client := &tracingRedis{next: redisMock, address: "localhost", port: 6379}

			err := test.run(ctx, client)
			if test.expectedErr != nil {
				require.ErrorIs(t, err, test.expectedErr)
			} else {
				require.NoError(t, err)
			}

			spans := recorder.Ended()
			require.Len(t, spans, 1)
			span := spans[0]
			assert.Equal(t, test.expectedOperation, span.Name())
			assert.Equal(t, trace.SpanKindClient, span.SpanKind())
			assert.Equal(t, routerSpan.SpanContext().SpanID(), span.Parent().SpanID())
			assert.Equal(t, test.expectedStatus, span.Status().Code)
			assert.Equal(t, test.expectedDescription, span.Status().Description)

			attributes := spanAttributes(span)
			assert.Equal(t, "redis", attributes[semconv.DBSystemNameKey].AsString())
			assert.Equal(t, test.expectedOperation, attributes[semconv.DBOperationNameKey].AsString())
			assert.Equal(t, "localhost", attributes[semconv.ServerAddressKey].AsString())
			assert.Equal(t, int64(6379), attributes[semconv.ServerPortKey].AsInt64())
			assertNoSensitiveData(t, spans, "test-key")
		})
	}
}

func TestServeHTTP_tracing(t *testing.T) {
	testCases := []struct {
		desc          string
		authTracing   bool
		redisTracing  bool
		expectedSpans []string
	}{
		{
			desc: "tracing disabled",
		},
		{
			desc:          "auth service tracing",
			authTracing:   true,
			expectedSpans: []string{"AuthRequest"},
		},
		{
			desc:          "Redis tracing",
			redisTracing:  true,
			expectedSpans: []string{"GET", "SET", "CL.THROTTLE"},
		},
		{
			desc:          "auth service and Redis tracing",
			authTracing:   true,
			redisTracing:  true,
			expectedSpans: []string{"GET", "AuthRequest", "SET", "CL.THROTTLE"},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			auth := newTestAuthService(t, false)
			config := newTestConfig(auth.URL)
			config.AuthService.Tracing = test.authTracing
			config.Redis.Tracing = test.redisTracing
			rl, redisMock := newTestRateLimiter(t, config)

			ctx, _, recorder := newTracingContext(t, true)
			req := newTestRequest(http.MethodGet, "/").WithContext(ctx)
			req.Header.Set(testTokenHeader, tokenWithScope("test-rate-limited")(t))

			rw := httptest.NewRecorder()
			rl.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Len(t, redisMock.throttleKeys(), 1)

			var spans []string
			for _, span := range recorder.Ended() {
				spans = append(spans, span.Name())
			}
			assert.Equal(t, test.expectedSpans, spans)
		})
	}
}

// TestServeHTTP_redaction checks.
func TestServeHTTP_redaction(t *testing.T) {
	auth := newTestAuthService(t, false)
	config := newTestConfig(auth.URL)
	config.Redis.Storage.Encrypt = true
	config.AuthService.Tracing = true
	config.Redis.Tracing = true
	rl, redisMock := newTestRateLimiter(t, config)
	errRedis := errors.New("connection reset")
	redisMock.throttleErr = errRedis
	redisMock.echoKey = true

	token := tokenWithScope("test-rate-limited")(t)
	encToken, err := rl.encryptString(token, testKeyPrefix)
	require.NoError(t, err)

	ctx, _, recorder := newCapturingTracingContext(t, []string{testTokenHeader}, []string{testTokenHeader})
	var logs bytes.Buffer
	ctx = zerolog.New(&logs).WithContext(ctx)

	requests := []struct {
		apiToken string
		getErr   error
		setErr   error
	}{
		{apiToken: token, getErr: errRedis},
		{},
		{apiToken: token, setErr: errRedis},
	}
	for _, request := range requests {
		redisMock.getErr = request.getErr
		redisMock.setErr = request.setErr

		req := newTestRequest(http.MethodGet, "/").WithContext(ctx)
		if request.apiToken != "" {
			req.Header.Set(testTokenHeader, request.apiToken)
		}

		rw := httptest.NewRecorder()
		rl.ServeHTTP(rw, req)
		assert.Equal(t, http.StatusOK, rw.Code)
	}

	var names []string
	for _, span := range recorder.Ended() {
		names = append(names, span.Name())
	}
	assert.Equal(t, []string{
		"GET", "AuthRequest", "CL.THROTTLE",
		"CL.THROTTLE",
		"GET", "AuthRequest", "SET", "CL.THROTTLE",
	}, names)
	assertNoSensitiveData(t, recorder.Ended(), token, encToken, testRemoteIP)

	assert.Contains(t, logs.String(), "REDACTED")
	for _, value := range []string{token, encToken, testRemoteIP} {
		assert.NotContains(t, logs.String(), value)
	}
}

// newTracingContext returns a context holding a span of a Traefik tracer, as set up for a router,
// with the tracing of the router enabled or not, and the recorder of the ended spans.
func newTracingContext(t *testing.T, tracingEnabled bool) (context.Context, trace.Span, *tracetest.SpanRecorder) {
	t.Helper()

	return newTracingContextWithTracer(t, tracingEnabled, nil, nil)
}

// newCapturingTracingContext returns a tracing context, with the given request and response headers
// captured in the spans, as configured in the Traefik tracing.
func newCapturingTracingContext(t *testing.T, requestHeaders, responseHeaders []string) (context.Context, trace.Span, *tracetest.SpanRecorder) {
	t.Helper()

	return newTracingContextWithTracer(t, true, requestHeaders, responseHeaders)
}

func newTracingContextWithTracer(t *testing.T, tracingEnabled bool, requestHeaders, responseHeaders []string) (context.Context, trace.Span, *tracetest.SpanRecorder) {
	t.Helper()

	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	tracer := tracing.NewTracer(provider.Tracer("test"), requestHeaders, responseHeaders, nil)
	ctx, span := tracer.Start(t.Context(), "router")
	t.Cleanup(func() { span.End() })

	return observability.WithObservability(ctx, observability.Observability{TracingEnabled: tracingEnabled}), span, recorder
}

// assertNoSensitiveData asserts that none of the sensitive values is in the spans: in their names,
// attributes, events or status descriptions.
func assertNoSensitiveData(t *testing.T, spans []sdktrace.ReadOnlySpan, sensitiveValues ...string) {
	t.Helper()

	for _, span := range spans {
		texts := []string{span.Name(), span.Status().Description}
		for _, kv := range span.Attributes() {
			texts = append(texts, kv.Value.String())
		}
		for _, event := range span.Events() {
			texts = append(texts, event.Name)
			for _, kv := range event.Attributes {
				texts = append(texts, kv.Value.String())
			}
		}
		for _, text := range texts {
			for _, value := range sensitiveValues {
				assert.NotContains(t, text, value)
			}
		}
	}
}

// newTestTracingClient returns a client tracing each attempt of its requests, as the middleware does.
func newTestTracingClient(t *testing.T) *http.Client {
	t.Helper()

	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)

	return &http.Client{
		Transport: newRetryRoundTripper(&tracingRoundTripper{
			next:             transport,
			sensitiveHeaders: sensitiveHeaders(testTokenHeader),
		}, newTestRetryConfig()),
	}
}

func spanAttributes(span sdktrace.ReadOnlySpan) map[attribute.Key]attribute.Value {
	attributes := make(map[attribute.Key]attribute.Value)
	for _, kv := range span.Attributes() {
		attributes[kv.Key] = kv.Value
	}
	return attributes
}
