package neonapiratelimiter

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/traefik/traefik/v3/pkg/middlewares/observability"
	"github.com/traefik/traefik/v3/pkg/observability/tracing"
	"go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"
	"go.opentelemetry.io/otel/trace"
)

// requestTracer returns the Traefik tracer of the request, when tracing is enabled for its router.
func requestTracer(ctx context.Context) *tracing.Tracer {
	if !observability.TracingEnabled(ctx) {
		return nil
	}
	return tracing.TracerFromContext(ctx)
}

// tracingRoundTripper traces each attempt of the requests to the auth service.
type tracingRoundTripper struct {
	next http.RoundTripper
	// sensitiveHeaders are redacted from the captured headers.
	sensitiveHeaders []string
}

// RoundTrip implements http.RoundTripper.
func (t *tracingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	tracer := requestTracer(req.Context())
	if tracer == nil {
		return t.next.RoundTrip(req)
	}
	ctx, span := tracer.Start(
		req.Context(),
		"AuthRequest",
		trace.WithSpanKind(trace.SpanKindClient),
	)
	defer span.End()
	// The request is cloned to propagate the trace context, as a RoundTripper must not modify it.
	req = req.Clone(ctx)
	tracing.InjectContextIntoCarrier(req)
	capturedReq := req.WithContext(ctx)
	capturedReq.Header = redactHeaders(req.Header, t.sensitiveHeaders)
	tracer.CaptureClientRequest(span, capturedReq)
	if resendCount, ok := ctx.Value(resendCountKey{}).(int); ok {
		span.SetAttributes(semconv.HTTPRequestResendCount(resendCount))
	}
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		// The error could hold the values of the sensitive headers, such as the API token.
		redactedErr := redactError(err, headerValues(req.Header, t.sensitiveHeaders)...)
		span.RecordError(redactedErr)
		span.SetStatus(codes.Error, redactedErr.Error())
		return nil, err
	}
	tracer.CaptureResponse(
		span,
		redactHeaders(resp.Header, t.sensitiveHeaders),
		resp.StatusCode,
		trace.SpanKindClient,
	)
	return resp, nil
}

// CloseIdleConnections closes the idle connections of the wrapped RoundTripper, as http.Client
// only reaches the RoundTripper it holds.
func (t *tracingRoundTripper) CloseIdleConnections() {
	closeIdleConnections(t.next)
}

// tracingRedis traces the Redis commands sent by the middleware.
type tracingRedis struct {
	next    neonRateLimiterRedisInterface
	address string
	port    int
}

func (t *tracingRedis) Get(ctx context.Context, key string) *redis.StringCmd {
	var cmd *redis.StringCmd
	t.trace(ctx, "GET", key, func(ctx context.Context) error {
		cmd = t.next.Get(ctx, key)
		return cmd.Err()
	})
	return cmd
}

func (t *tracingRedis) Set(
	ctx context.Context,
	key string,
	value any,
	expiration time.Duration,
) *redis.StatusCmd {
	var cmd *redis.StatusCmd
	t.trace(ctx, "SET", key, func(ctx context.Context) error {
		cmd = t.next.Set(ctx, key, value, expiration)
		return cmd.Err()
	})
	return cmd
}

func (t *tracingRedis) Process(ctx context.Context, cmd redis.Cmder) error {
	var err error
	t.trace(ctx, strings.ToUpper(cmd.Name()), commandKey(cmd), func(ctx context.Context) error {
		err = t.next.Process(ctx, cmd)
		return err
	})
	return err
}

// trace runs a Redis command within a span, which does not record the command arguments. The key is
// also redacted from the recorded error.
func (t *tracingRedis) trace(
	ctx context.Context,
	operation,
	key string,
	run func(ctx context.Context) error,
) {
	tracer := requestTracer(ctx)
	if tracer == nil {
		_ = run(ctx)
		return
	}
	ctx, span := tracer.Start(ctx, operation, trace.WithSpanKind(trace.SpanKindClient))
	defer span.End()
	span.SetAttributes(
		semconv.DBSystemNameRedis,
		semconv.DBOperationName(operation),
		semconv.ServerAddress(t.address),
		semconv.ServerPort(t.port),
	)
	// A missing key is a cache miss rather than an error.
	if err := run(ctx); err != nil && !errors.Is(err, redis.Nil) {
		err = redactError(err, key)
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
}

// commandKey returns the key of a Redis command, which is its first argument.
func commandKey(cmd redis.Cmder) string {
	if args := cmd.Args(); len(args) > 1 {
		if key, ok := args[1].(string); ok {
			return key
		}
	}
	return ""
}
