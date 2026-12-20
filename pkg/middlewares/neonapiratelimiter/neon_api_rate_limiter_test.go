package neonapiratelimiter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/middlewares/forwardedheaders"
)

const (
	testTokenHeader = "x-test-token-header"
	testKeyPrefix   = "test:token:prefix"
	testRemoteIP    = "192.168.0.10"
)

func TestNew_config(t *testing.T) {
	testCases := []struct {
		desc      string
		config    func(config *dynamic.NeonAPIRateLimit)
		expectErr bool
	}{
		{
			desc:   "valid config",
			config: func(config *dynamic.NeonAPIRateLimit) {},
		},
		{
			desc: "missing Redis config",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.Redis = nil
			},
			expectErr: true,
		},
		{
			desc: "missing auth service config",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.AuthService.ServiceUrl = ""
			},
			expectErr: true,
		},
		{
			desc: "invalid source range",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.SourceRange = []string{"not-an-ip"}
			},
			expectErr: true,
		},
		{
			desc: "request header source criterion",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.SourceCriterion = &dynamic.SourceCriterion{RequestHeaderName: "X-Client"}
			},
		},
		{
			desc: "request host source criterion",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.SourceCriterion = &dynamic.SourceCriterion{RequestHost: true}
			},
		},
		{
			desc: "conflicting source criteria",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.SourceCriterion = &dynamic.SourceCriterion{
					IPStrategy:        &dynamic.IPStrategy{},
					RequestHeaderName: "X-Client",
				}
			},
			expectErr: true,
		},
		{
			desc: "token header as source criterion",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.SourceCriterion = &dynamic.SourceCriterion{RequestHeaderName: testTokenHeader}
			},
			expectErr: true,
		},
		{
			desc: "token header in another case as source criterion",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.SourceCriterion = &dynamic.SourceCriterion{
					RequestHeaderName: http.CanonicalHeaderKey(testTokenHeader),
				}
			},
			expectErr: true,
		},
		{
			desc: "token header as source criterion without encryption",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.Redis.Storage.Encrypt = false
				config.SourceCriterion = &dynamic.SourceCriterion{RequestHeaderName: testTokenHeader}
			},
			expectErr: true,
		},
		{
			desc: "service scope name outside of the prefix filter",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.Scopes.ServiceScopeName = "service"
			},
			expectErr: true,
		},
		{
			desc: "unlimited scope name outside of the prefix filter",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.Scopes.RateScopeUnlimitedName = "unlimited"
			},
			expectErr: true,
		},
		{
			desc: "limited scope name outside of the prefix filter",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.Scopes.RateScopeLimitedName = "limited"
			},
			expectErr: true,
		},
		{
			desc: "scope names with an empty prefix filter",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.Scopes.PrefixFilter = nil
				config.Scopes.ServiceScopeName = "service"
				config.Scopes.RateScopeUnlimitedName = "unlimited"
				config.Scopes.RateScopeLimitedName = "limited"
			},
		},
		{
			desc: "unset scope names",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.Scopes.ServiceScopeName = ""
				config.Scopes.RateScopeUnlimitedName = ""
				config.Scopes.RateScopeLimitedName = ""
			},
		},
		{
			desc: "nil storage and scopes",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.Redis.Storage = nil
				config.Scopes = nil
			},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			config := newTestConfig("http://test.localhost")
			test.config(&config)

			_, err := newNeonAPIRateLimiter(t.Context(), http.NotFoundHandler(), config, "test")
			if test.expectErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestServeHTTP_publicRateLimit(t *testing.T) {
	config := newTestConfig("http://test.localhost")
	rl, redisMock := newTestRateLimiter(t, config)

	for range 2 {
		rw := httptest.NewRecorder()
		rl.ServeHTTP(rw, newTestRequest(http.MethodGet, "/"))
		assert.Equal(t, http.StatusOK, rw.Code)
	}

	rw := httptest.NewRecorder()
	rl.ServeHTTP(rw, newTestRequest(http.MethodGet, "/"))

	// The recorder header map stays mutable after WriteHeader, the result holds what was sent.
	res := rw.Result()
	assert.Equal(t, http.StatusTooManyRequests, res.StatusCode)
	assert.Equal(t, "application/json", res.Header.Get("Content-Type"))
	assert.Equal(t, "*", res.Header.Get("Access-Control-Allow-Origin"))
	assert.Equal(t, "10", res.Header.Get("Retry-After"))
	assert.Equal(t, "0", res.Header.Get("X-RateLimit-Remaining"))

	var body rateLimitResponse
	require.NoError(t, json.NewDecoder(rw.Body).Decode(&body))
	assert.Equal(t, "API rate limit exceeded", body.Message)

	assert.Equal(t, []string{
		throttleKey(testRemoteIP),
		throttleKey(testRemoteIP),
		throttleKey(testRemoteIP),
	}, redisMock.throttleKeys())
}

func TestServeHTTP_passthrough(t *testing.T) {
	testCases := []struct {
		desc              string
		config            func(config *dynamic.NeonAPIRateLimit)
		method            string
		expectPassthrough bool
	}{
		{
			desc: "allowed source range",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.SourceCriterion = &dynamic.SourceCriterion{IPStrategy: &dynamic.IPStrategy{}}
				config.SourceRange = []string{"192.168.0.0/24"}
			},
			method:            http.MethodGet,
			expectPassthrough: true,
		},
		{
			desc: "source outside of the allowed range",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.SourceCriterion = &dynamic.SourceCriterion{IPStrategy: &dynamic.IPStrategy{}}
				config.SourceRange = []string{"10.0.0.0/24"}
			},
			method: http.MethodGet,
		},
		{
			desc: "request method passthrough",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.RequestMethodsPassthrough = []string{"options"}
			},
			method:            http.MethodOptions,
			expectPassthrough: true,
		},
		{
			desc: "request method not passed through",
			config: func(config *dynamic.NeonAPIRateLimit) {
				config.RequestMethodsPassthrough = []string{"options"}
			},
			method: http.MethodGet,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			config := newTestConfig("http://test.localhost")
			test.config(&config)
			rl, redisMock := newTestRateLimiter(t, config)

			rw := httptest.NewRecorder()
			rl.ServeHTTP(rw, newTestRequest(test.method, "/"))

			assert.Equal(t, http.StatusOK, rw.Code)
			if test.expectPassthrough {
				assert.Empty(t, redisMock.throttleKeys())
			} else {
				assert.Equal(t, []string{throttleKey(testRemoteIP)}, redisMock.throttleKeys())
			}
		})
	}
}

func TestServeHTTP_source(t *testing.T) {
	limitedToken := tokenWithScope("test-rate-limited")(t)

	testCases := []struct {
		desc            string
		sourceCriterion *dynamic.SourceCriterion
		strict          bool
		header          string
		token           string
		expectedKeys    []string
	}{
		{
			desc:            "request header",
			sourceCriterion: &dynamic.SourceCriterion{RequestHeaderName: "X-Client"},
			header:          "client-1",
			expectedKeys:    []string{throttleKey("client-1")},
		},
		{
			desc:            "missing request header fails open",
			sourceCriterion: &dynamic.SourceCriterion{RequestHeaderName: "X-Client"},
		},
		{
			desc:            "missing X-Forwarded-For fails open",
			sourceCriterion: &dynamic.SourceCriterion{IPStrategy: &dynamic.IPStrategy{Depth: 2}},
		},
		{
			desc:            "strict with request header",
			sourceCriterion: &dynamic.SourceCriterion{RequestHeaderName: "X-Client"},
			strict:          true,
			header:          "client-1",
			expectedKeys:    []string{throttleKey("client-1")},
		},
		{
			desc:            "strict with missing request header",
			sourceCriterion: &dynamic.SourceCriterion{RequestHeaderName: "X-Client"},
			strict:          true,
			expectedKeys:    []string{sharedThrottleKey("public")},
		},
		{
			desc:            "strict with missing X-Forwarded-For",
			sourceCriterion: &dynamic.SourceCriterion{IPStrategy: &dynamic.IPStrategy{Depth: 2}},
			strict:          true,
			expectedKeys:    []string{sharedThrottleKey("public")},
		},
		{
			desc:            "strict with malformed token",
			sourceCriterion: &dynamic.SourceCriterion{RequestHeaderName: "X-Client"},
			strict:          true,
			token:           "not-a-valid-value",
			expectedKeys:    []string{sharedThrottleKey("public")},
		},
		{
			desc:            "missing request header with verified token without rate limited scope fails open",
			sourceCriterion: &dynamic.SourceCriterion{RequestHeaderName: "X-Client"},
			token:           tokenWithScope("read")(t),
		},
		{
			desc:            "strict with verified token without rate limited scope",
			sourceCriterion: &dynamic.SourceCriterion{RequestHeaderName: "X-Client"},
			strict:          true,
			token:           tokenWithScope("read")(t),
			expectedKeys:    []string{sharedThrottleKey("public")},
		},
		{
			desc:            "strict with limited token",
			sourceCriterion: &dynamic.SourceCriterion{RequestHeaderName: "X-Client"},
			strict:          true,
			token:           limitedToken,
			expectedKeys:    []string{throttleKey(limitedToken)},
		},
		{
			desc:            "strict with unlimited token",
			sourceCriterion: &dynamic.SourceCriterion{RequestHeaderName: "X-Client"},
			strict:          true,
			token:           tokenWithScope("test-rate-unlimited")(t),
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			auth := newTestAuthService(t, false)
			config := newTestConfig(auth.URL)
			config.SourceCriterion = test.sourceCriterion
			config.StrictRateLimit = test.strict
			rl, redisMock := newTestRateLimiter(t, config)

			req := newTestRequest(http.MethodGet, "/")
			if test.header != "" {
				req.Header.Set("X-Client", test.header)
			}
			if test.token != "" {
				req.Header.Set(testTokenHeader, test.token)
			}

			rw := httptest.NewRecorder()
			rl.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, test.expectedKeys, redisMock.throttleKeys())
		})
	}
}

func TestServeHTTP_strictRateLimit(t *testing.T) {
	config := newTestConfig("http://test.localhost")
	config.SourceCriterion = &dynamic.SourceCriterion{RequestHeaderName: "X-Client"}
	config.StrictRateLimit = true
	rl, redisMock := newTestRateLimiter(t, config)

	var codes []int
	for i := range 3 {
		req := newTestRequest(http.MethodGet, "/")
		req.RemoteAddr = "192.168.0." + strconv.Itoa(i+1) + ":1234"

		rw := httptest.NewRecorder()
		rl.ServeHTTP(rw, req)
		codes = append(codes, rw.Code)
	}

	assert.Equal(t, []int{http.StatusOK, http.StatusOK, http.StatusTooManyRequests}, codes)
	assert.Equal(t, []int64{1, 1000, 600, 1}, redisMock.lastThrottleArgs())
}

func TestServeHTTP_ipStrategyDepthWithExcludedIPs(t *testing.T) {
	testCases := []struct {
		desc          string
		xForwardedFor string
		strict        bool
		expectedKeys  []string
	}{
		{
			desc:          "client appended",
			xForwardedFor: "192.168.1.7, 10.0.0.1",
			expectedKeys:  []string{throttleKey("192.168.1.7")},
		},
		{
			desc:          "client supplied entries are ignored",
			xForwardedFor: "172.16.0.66, 172.16.0.67, 192.168.1.7, 10.0.0.1",
			expectedKeys:  []string{throttleKey("192.168.1.7")},
		},
		{
			desc:          "entries without spaces",
			xForwardedFor: "192.168.1.7,10.0.0.1",
			expectedKeys:  []string{throttleKey("192.168.1.7")},
		},
		{
			desc:          "excluded IPs are ignored when depth is set",
			xForwardedFor: "10.0.0.7, 10.0.0.1",
			expectedKeys:  []string{throttleKey("10.0.0.7")},
		},
		{
			desc:          "excluded IPs are not skipped when counting the depth",
			xForwardedFor: "192.168.1.7, 10.0.0.2, 10.0.0.1",
			expectedKeys:  []string{throttleKey("10.0.0.2")},
		},
		{
			desc:          "fewer entries than the depth fails open",
			xForwardedFor: "192.168.1.7",
		},
		{
			desc: "missing X-Forwarded-For fails open",
		},
		{
			desc:          "strict with fewer entries than the depth",
			xForwardedFor: "192.168.1.7",
			strict:        true,
			expectedKeys:  []string{sharedThrottleKey("public")},
		},
		{
			desc:         "strict with missing X-Forwarded-For",
			strict:       true,
			expectedKeys: []string{sharedThrottleKey("public")},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			config := newTestConfig("http://test.localhost")
			config.SourceCriterion = newDepthSourceCriterion()
			config.StrictRateLimit = test.strict
			rl, redisMock := newTestRateLimiter(t, config)

			req := newTestRequest(http.MethodGet, "/")
			req.RemoteAddr = "10.0.0.9:1234"
			if test.xForwardedFor != "" {
				req.Header.Set("X-Forwarded-For", test.xForwardedFor)
			}

			rw := httptest.NewRecorder()
			rl.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, test.expectedKeys, redisMock.throttleKeys())
		})
	}
}

// The depth strategy relies on the entrypoint keeping the X-Forwarded-For header of trusted peers only,
// and joining multiple X-Forwarded-For headers, before the middleware reads the first one.
func TestServeHTTP_ipStrategyDepthBehindEntryPoint(t *testing.T) {
	testCases := []struct {
		desc          string
		remoteAddr    string
		xForwardedFor []string
		expectedKeys  []string
	}{
		{
			desc:          "trusted peer",
			remoteAddr:    "10.0.0.9:1234",
			xForwardedFor: []string{"192.168.1.7, 10.0.0.1"},
			expectedKeys:  []string{throttleKey("192.168.1.7")},
		},
		{
			desc:          "trusted peer with multiple X-Forwarded-For headers",
			remoteAddr:    "10.0.0.9:1234",
			xForwardedFor: []string{"192.168.1.7", "10.0.0.1"},
			expectedKeys:  []string{throttleKey("192.168.1.7")},
		},
		{
			desc:          "untrusted peer fails open",
			remoteAddr:    "192.168.2.50:1234",
			xForwardedFor: []string{"192.168.1.7, 10.0.0.1"},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			config := newTestConfig("http://test.localhost")
			config.SourceCriterion = newDepthSourceCriterion()
			rl, redisMock := newTestRateLimiter(t, config)

			entryPoint, err := forwardedheaders.NewXForwarded(false, []string{"10.0.0.0/24"}, nil, false, false, rl)
			require.NoError(t, err)

			req := newTestRequest(http.MethodGet, "/")
			req.RemoteAddr = test.remoteAddr
			for _, value := range test.xForwardedFor {
				req.Header.Add("X-Forwarded-For", value)
			}

			rw := httptest.NewRecorder()
			entryPoint.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, test.expectedKeys, redisMock.throttleKeys())
		})
	}
}

// newDepthSourceCriterion sets both the depth and the excluded IPs,
// in which case Traefik ignores the excluded IPs.
func newDepthSourceCriterion() *dynamic.SourceCriterion {
	return &dynamic.SourceCriterion{
		IPStrategy: &dynamic.IPStrategy{
			ExcludedIPs: []string{"10.0.0.0/24"},
			Depth:       2,
		},
	}
}

func TestServeHTTP_throttleFailure(t *testing.T) {
	testCases := []struct {
		desc          string
		throttleErr   error
		throttleReply []string
	}{
		{
			desc:        "Redis error",
			throttleErr: errors.New("connection refused"),
		},
		{
			desc:          "unexpected reply length",
			throttleReply: []string{"1", "2"},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			rl, redisMock := newTestRateLimiter(t, newTestConfig("http://test.localhost"))
			redisMock.throttleErr = test.throttleErr
			redisMock.throttleReply = test.throttleReply

			rw := httptest.NewRecorder()
			rl.ServeHTTP(rw, newTestRequest(http.MethodGet, "/"))

			assert.Equal(t, http.StatusOK, rw.Code)
		})
	}
}

func TestServeHTTP_token(t *testing.T) {
	testCases := []struct {
		desc                string
		token               func(t *testing.T) string
		fromQuery           bool
		authRejects         bool
		disableTokenLimit   bool
		expectedAuthCalls   int64
		expectTokenThrottle bool
		expectUnlimited     bool
		expectCached        bool
	}{
		{
			desc:  "malformed token",
			token: func(t *testing.T) string { t.Helper(); return "not-a-token" },
		},
		{
			desc:              "rejected token",
			token:             tokenWithScope("test-rate-limited"),
			authRejects:       true,
			expectedAuthCalls: 1,
		},
		{
			desc:                "limited scope",
			token:               tokenWithScope("test-rate-limited"),
			expectedAuthCalls:   1,
			expectTokenThrottle: true,
			expectCached:        true,
		},
		{
			desc:                "limited scope from query parameter",
			token:               tokenWithScope("test-rate-limited"),
			fromQuery:           true,
			expectedAuthCalls:   1,
			expectTokenThrottle: true,
			expectCached:        true,
		},
		{
			desc:              "unlimited scope",
			token:             tokenWithScope("test-rate-unlimited"),
			expectedAuthCalls: 1,
			expectUnlimited:   true,
			expectCached:      true,
		},
		{
			desc:              "service scope",
			token:             tokenWithScope("test-token"),
			expectedAuthCalls: 1,
			expectUnlimited:   true,
			expectCached:      true,
		},
		{
			desc:              "unlimited scope takes precedence over limited scope",
			token:             tokenWithScope("read test-rate-limited test-rate-unlimited"),
			expectedAuthCalls: 1,
			expectUnlimited:   true,
			expectCached:      true,
		},
		{
			desc:              "scope array claim",
			token:             tokenWithScope([]string{"read", "test-rate-unlimited"}),
			expectedAuthCalls: 1,
			expectUnlimited:   true,
			expectCached:      true,
		},
		{
			desc:              "scope not matching the prefix filter",
			token:             tokenWithScope("other:unlimited"),
			expectedAuthCalls: 1,
			expectCached:      true,
		},
		{
			desc:              "unexpected scope claim type",
			token:             tokenWithScope(42),
			expectedAuthCalls: 1,
			expectCached:      true,
		},
		{
			desc:              "token rate limit disabled",
			token:             tokenWithScope("read"),
			disableTokenLimit: true,
			expectedAuthCalls: 1,
			expectUnlimited:   true,
			expectCached:      true,
		},
		{
			desc:              "token rate limit disabled without scopes",
			token:             tokenWithScope(nil),
			disableTokenLimit: true,
			expectedAuthCalls: 1,
			expectCached:      true,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			auth := newTestAuthService(t, test.authRejects)
			config := newTestConfig(auth.URL)
			config.ApplyTokenRateLimit = !test.disableTokenLimit
			rl, redisMock := newTestRateLimiter(t, config)

			token := test.token(t)
			req := newTestRequest(http.MethodGet, "/")
			if test.fromQuery {
				req.URL.RawQuery = "exampleQueryParam=" + token
			} else {
				req.Header.Set(testTokenHeader, token)
			}

			rw := httptest.NewRecorder()
			rl.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, test.expectedAuthCalls, auth.calls.Load())

			switch {
			case test.expectUnlimited:
				assert.Empty(t, redisMock.throttleKeys())
			case test.expectTokenThrottle:
				assert.Equal(t, []string{throttleKey(token)}, redisMock.throttleKeys())
				assert.Equal(t, []int64{4, 1000, 600, 1}, redisMock.lastThrottleArgs())
			default:
				assert.Equal(t, []string{throttleKey(testRemoteIP)}, redisMock.throttleKeys())
				assert.Equal(t, []int64{1, 1000, 600, 1}, redisMock.lastThrottleArgs())
			}

			_, cached := redisMock.value(tokenCacheKey(token))
			assert.Equal(t, test.expectCached, cached)
		})
	}
}

func TestServeHTTP_tokenEncryptionFailure(t *testing.T) {
	testCases := []struct {
		desc         string
		strict       bool
		header       string
		expectedKeys []string
	}{
		{
			desc:         "token rate limit applied to the source",
			header:       "client-1",
			expectedKeys: []string{throttleKey("client-1")},
		},
		{
			desc: "missing source fails open",
		},
		{
			desc:         "strict with source",
			strict:       true,
			header:       "client-1",
			expectedKeys: []string{throttleKey("client-1")},
		},
		{
			desc:         "strict with missing source",
			strict:       true,
			expectedKeys: []string{sharedThrottleKey("token")},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			auth := newTestAuthService(t, false)
			config := newTestConfig(auth.URL)
			config.SourceCriterion = &dynamic.SourceCriterion{RequestHeaderName: "X-Client"}
			config.StrictRateLimit = test.strict
			config.Redis.Storage.Encrypt = true
			rl, redisMock := newTestRateLimiter(t, config)
			rl.redis.storage.encryptPrimitive = failingDeterministicAEAD{}

			req := newTestRequest(http.MethodGet, "/")
			req.Header.Set(testTokenHeader, tokenWithScope("test-rate-limited")(t))
			if test.header != "" {
				req.Header.Set("X-Client", test.header)
			}

			rw := httptest.NewRecorder()
			rl.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, int64(1), auth.calls.Load())
			assert.Empty(t, redisMock.keys())
			assert.Equal(t, test.expectedKeys, redisMock.throttleKeys())
			if len(test.expectedKeys) > 0 {
				assert.Equal(t, []int64{4, 1000, 600, 1}, redisMock.lastThrottleArgs())
			}
		})
	}
}

// failingDeterministicAEAD simulates a token that cannot be prepared for storage.
type failingDeterministicAEAD struct{}

func (failingDeterministicAEAD) EncryptDeterministically(_, _ []byte) ([]byte, error) {
	return nil, errors.New("encryption failed")
}

func (failingDeterministicAEAD) DecryptDeterministically(_, _ []byte) ([]byte, error) {
	return nil, errors.New("decryption failed")
}

func TestServeHTTP_unconfiguredTokenSource(t *testing.T) {
	auth := newTestAuthService(t, false)
	config := newTestConfig(auth.URL)
	config.TokenHeader = ""
	config.TokenQueryParam = ""
	rl, redisMock := newTestRateLimiter(t, config)

	token := tokenWithScope("test-rate-unlimited")(t)
	req := newTestRequest(http.MethodGet, "/?="+token)
	req.Header.Set("", token)

	rw := httptest.NewRecorder()
	rl.ServeHTTP(rw, req)

	assert.Equal(t, http.StatusOK, rw.Code)
	assert.Equal(t, int64(0), auth.calls.Load())
	assert.Equal(t, []string{throttleKey(testRemoteIP)}, redisMock.throttleKeys())
}

func TestServeHTTP_tokenLookupFailure(t *testing.T) {
	testCases := []struct {
		desc                string
		token               func(t *testing.T) string
		authRejects         bool
		disableTokenLimit   bool
		expectTokenThrottle bool
		expectUnlimited     bool
	}{
		{
			desc:            "verified token with unlimited scope",
			token:           tokenWithScope("test-rate-unlimited"),
			expectUnlimited: true,
		},
		{
			desc:                "verified token with limited scope",
			token:               tokenWithScope("test-rate-limited"),
			expectTokenThrottle: true,
		},
		{
			desc:  "verified token without rate limited scope",
			token: tokenWithScope("read"),
		},
		{
			desc:              "verified token with token rate limit disabled",
			token:             tokenWithScope("read"),
			disableTokenLimit: true,
			expectUnlimited:   true,
		},
		{
			desc:        "rejected token",
			token:       tokenWithScope("test-rate-unlimited"),
			authRejects: true,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			auth := newTestAuthService(t, test.authRejects)
			config := newTestConfig(auth.URL)
			config.ApplyTokenRateLimit = !test.disableTokenLimit
			rl, redisMock := newTestRateLimiter(t, config)
			redisMock.getErr = errors.New("connection refused")

			token := test.token(t)
			req := newTestRequest(http.MethodGet, "/")
			req.Header.Set(testTokenHeader, token)

			rw := httptest.NewRecorder()
			rl.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, int64(1), auth.calls.Load())
			assert.Empty(t, redisMock.keys())

			switch {
			case test.expectUnlimited:
				assert.Empty(t, redisMock.throttleKeys())
			case test.expectTokenThrottle:
				assert.Equal(t, []string{throttleKey(token)}, redisMock.throttleKeys())
				assert.Equal(t, []int64{4, 1000, 600, 1}, redisMock.lastThrottleArgs())
			default:
				assert.Equal(t, []string{throttleKey(testRemoteIP)}, redisMock.throttleKeys())
				assert.Equal(t, []int64{1, 1000, 600, 1}, redisMock.lastThrottleArgs())
			}
		})
	}
}

func TestServeHTTP_tokenCached(t *testing.T) {
	auth := newTestAuthService(t, false)
	rl, _ := newTestRateLimiter(t, newTestConfig(auth.URL))

	token := tokenWithScope("test-rate-unlimited")(t)
	for range 3 {
		req := newTestRequest(http.MethodGet, "/")
		req.Header.Set(testTokenHeader, token)

		rw := httptest.NewRecorder()
		rl.ServeHTTP(rw, req)
		assert.Equal(t, http.StatusOK, rw.Code)
	}

	assert.Equal(t, int64(1), auth.calls.Load())
}

func TestServeHTTP_tokenCacheTTL(t *testing.T) {
	testCases := []struct {
		desc        string
		expiry      *time.Time
		expectedTTL time.Duration
	}{
		{
			desc:        "no expiry",
			expectedTTL: maxTokenCacheTTL,
		},
		{
			desc:        "expiry beyond the maximum TTL",
			expiry:      new(time.Now().Add(48 * time.Hour)),
			expectedTTL: maxTokenCacheTTL,
		},
		{
			desc:        "expiry within the maximum TTL",
			expiry:      new(time.Now().Add(time.Hour)),
			expectedTTL: time.Hour,
		},
		{
			desc:   "expired",
			expiry: new(time.Now().Add(-time.Hour)),
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			auth := newTestAuthService(t, false)
			rl, redisMock := newTestRateLimiter(t, newTestConfig(auth.URL))

			claims := map[string]any{"scope": "test-rate-limited"}
			if test.expiry != nil {
				claims["exp"] = test.expiry.Unix()
			}
			token := newTestToken(t, claims)

			req := newTestRequest(http.MethodGet, "/")
			req.Header.Set(testTokenHeader, token)
			rl.ServeHTTP(httptest.NewRecorder(), req)

			ttl, cached := redisMock.ttl(tokenCacheKey(token))
			if test.expectedTTL == 0 {
				assert.False(t, cached)
				return
			}
			require.True(t, cached)
			assert.InDelta(t, test.expectedTTL.Seconds(), ttl.Seconds(), 5)
		})
	}
}

func TestServeHTTP_encryptedStorage(t *testing.T) {
	auth := newTestAuthService(t, false)
	config := newTestConfig(auth.URL)
	config.Redis.Storage.Encrypt = true
	rl, redisMock := newTestRateLimiter(t, config)

	token := tokenWithScope("test-rate-limited")(t)
	send := func() {
		t.Helper()

		req := newTestRequest(http.MethodGet, "/")
		req.Header.Set(testTokenHeader, token)

		rw := httptest.NewRecorder()
		rl.ServeHTTP(rw, req)
		assert.Equal(t, http.StatusOK, rw.Code)
	}

	send()
	send()
	assert.Equal(t, int64(1), auth.calls.Load())

	keys := redisMock.keys()
	require.Len(t, keys, 1)
	assert.NotContains(t, keys[0], token)
	for _, key := range redisMock.throttleKeys() {
		assert.NotContains(t, key, token)
	}

	value, _ := redisMock.value(keys[0])
	assert.Equal(t, redisVerifiedTokenValue, value)
}

func TestServeHTTP_cachedToken(t *testing.T) {
	testCases := []struct {
		desc        string
		cachedValue string
	}{
		{
			desc:        "verified token value",
			cachedValue: redisVerifiedTokenValue,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			auth := newTestAuthService(t, true)
			config := newTestConfig(auth.URL)
			config.Redis.Storage.Encrypt = true
			rl, redisMock := newTestRateLimiter(t, config)

			token := tokenWithScope("test-rate-limited")(t)
			encToken, err := rl.encryptString(token, testKeyPrefix)
			require.NoError(t, err)
			redisMock.set(tokenCacheKey(encToken), test.cachedValue, time.Hour)

			req := newTestRequest(http.MethodGet, "/")
			req.Header.Set(testTokenHeader, token)

			rw := httptest.NewRecorder()
			rl.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, int64(0), auth.calls.Load())
			assert.Equal(t, []string{throttleKey(encToken)}, redisMock.throttleKeys())
			assert.Equal(t, []int64{4, 1000, 600, 1}, redisMock.lastThrottleArgs())
		})
	}
}

// Middlewares reading the scopes from different claims can share a cache, as it only records that
// the auth service verified the token.
func TestServeHTTP_sharedCacheWithDifferentClaimNames(t *testing.T) {
	auth := newTestAuthService(t, false)

	scopeLimiter, redisMock := newTestRateLimiter(t, newTestConfig(auth.URL))

	scpConfig := newTestConfig(auth.URL)
	scpConfig.Scopes.ClaimName = "scp"
	scpLimiter, _ := newTestRateLimiter(t, scpConfig)
	scpLimiter.redis.client = redisMock

	token := newTestToken(t, map[string]any{"scope": "test-rate-unlimited", "scp": "read"})
	for _, rl := range []*neonAPIRateLimiter{scopeLimiter, scpLimiter} {
		req := newTestRequest(http.MethodGet, "/")
		req.Header.Set(testTokenHeader, token)

		rw := httptest.NewRecorder()
		rl.ServeHTTP(rw, req)
		assert.Equal(t, http.StatusOK, rw.Code)
	}

	assert.Equal(t, int64(1), auth.calls.Load())
	assert.Equal(t, []string{throttleKey(testRemoteIP)}, redisMock.throttleKeys())
	assert.Equal(t, []int64{1, 1000, 600, 1}, redisMock.lastThrottleArgs())
}

// TestServeHTTP_encryptedTokenGuarantees checks, with encrypted storage and across the token lookup
// and verification paths, that the token never reaches Redis in plain text and its scopes never
// reach Redis, that a verified token gets the rate limit of its scopes, and that any other token
// gets the public one.
func TestServeHTTP_encryptedTokenGuarantees(t *testing.T) {
	type setupFunc func(rl *neonAPIRateLimiter, redisMock *mockRedis, tokenKey string)

	scenarios := []struct {
		desc  string
		setup setupFunc
		// cached is set when the token is verified from the cache without asking the auth service,
		// so a token cached before the auth service started rejecting it is still verified.
		cached bool
		// sourceKeyed is set when the token cannot be encrypted, so its rate limit is keyed by source.
		sourceKeyed bool
	}{
		{
			desc: "cache miss",
		},
		{
			desc: "cache hit",
			setup: func(_ *neonAPIRateLimiter, redisMock *mockRedis, tokenKey string) {
				redisMock.set(tokenKey, redisVerifiedTokenValue, time.Hour)
			},
			cached: true,
		},
		{
			desc: "cache hit with an unexpected value",
			setup: func(_ *neonAPIRateLimiter, redisMock *mockRedis, tokenKey string) {
				redisMock.set(tokenKey, "unexpected", time.Hour)
			},
			cached: true,
		},
		{
			desc: "lookup failure",
			setup: func(_ *neonAPIRateLimiter, redisMock *mockRedis, _ string) {
				redisMock.getErr = errors.New("connection refused")
			},
		},
		{
			desc: "encryption failure",
			setup: func(rl *neonAPIRateLimiter, _ *mockRedis, _ string) {
				rl.redis.storage.encryptPrimitive = failingDeterministicAEAD{}
			},
			sourceKeyed: true,
		},
	}

	tokens := []struct {
		desc  string
		token func(t *testing.T) string
		// level is the rate limit level of the token once verified.
		level scopeLevel
	}{
		{
			desc:  "limited scope",
			token: tokenWithScope("read test-rate-limited"),
			level: scopeLevelLimited,
		},
		{
			desc:  "unlimited scope",
			token: tokenWithScope("test-rate-unlimited"),
			level: scopeLevelUnlimited,
		},
		{
			desc:  "service and limited scopes",
			token: tokenWithScope([]string{"test-rate-limited", "test-token"}),
			level: scopeLevelUnlimited,
		},
		{
			desc:  "no rate limit scope",
			token: tokenWithScope("read write"),
			level: scopeLevelNone,
		},
		{
			desc:  "no scope claim",
			token: tokenWithScope(nil),
			level: scopeLevelNone,
		},
		{
			desc:  "malformed token",
			token: func(t *testing.T) string { t.Helper(); return "not-a-valid-value" },
			level: scopeLevelNone,
		},
	}

	for _, scenario := range scenarios {
		for _, token := range tokens {
			for _, authRejects := range []bool{false, true} {
				desc := fmt.Sprintf("%s, %s, auth service rejects %t", scenario.desc, token.desc, authRejects)
				t.Run(desc, func(t *testing.T) {
					t.Parallel()

					auth := newTestAuthService(t, authRejects)
					config := newTestConfig(auth.URL)
					config.Redis.Storage.Encrypt = true
					rl, redisMock := newTestRateLimiter(t, config)

					rawToken := token.token(t)
					encToken, err := rl.encryptString(rawToken, testKeyPrefix)
					require.NoError(t, err)
					if scenario.setup != nil {
						scenario.setup(rl, redisMock, tokenCacheKey(encToken))
					}

					req := newTestRequest(http.MethodGet, "/")
					req.Header.Set(testTokenHeader, rawToken)

					rw := httptest.NewRecorder()
					rl.ServeHTTP(rw, req)

					assert.Equal(t, http.StatusOK, rw.Code)

					for _, key := range redisMock.accessed() {
						assert.NotContains(t, key, rawToken)
					}
					for _, value := range redisMock.written() {
						assert.Equal(t, redisVerifiedTokenValue, value)
					}

					level := scopeLevelNone
					if !authRejects || scenario.cached {
						level = token.level
					}
					switch level {
					case scopeLevelUnlimited:
						assert.Empty(t, redisMock.throttleKeys())
					case scopeLevelLimited:
						expectedKey := throttleKey(encToken)
						if scenario.sourceKeyed {
							expectedKey = throttleKey(testRemoteIP)
						}
						assert.Equal(t, []string{expectedKey}, redisMock.throttleKeys())
						assert.Equal(t, []int64{4, 1000, 600, 1}, redisMock.lastThrottleArgs())
					default:
						assert.Equal(t, []string{throttleKey(testRemoteIP)}, redisMock.throttleKeys())
						assert.Equal(t, []int64{1, 1000, 600, 1}, redisMock.lastThrottleArgs())
					}
				})
			}
		}
	}
}

func TestFetchVerifyToken_canceledContext(t *testing.T) {
	auth := newTestAuthService(t, false)
	rl, _ := newTestRateLimiter(t, newTestConfig(auth.URL))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	logger := zerolog.Nop()
	assert.False(t, rl.fetchVerifyToken(ctx, "token", &logger))
	assert.Equal(t, int64(0), auth.calls.Load())
}

func TestResolveScopeLevel(t *testing.T) {
	testCases := []struct {
		desc     string
		scopes   string
		config   func(scopes *dynamic.NeonAPIRateLimitScopes)
		expected scopeLevel
	}{
		{
			desc:     "no applicable scopes",
			scopes:   "read write",
			expected: scopeLevelNone,
		},
		{
			desc:     "empty prefix filter considers all scopes",
			scopes:   "read test-rate-limited",
			config:   func(scopes *dynamic.NeonAPIRateLimitScopes) { scopes.PrefixFilter = nil },
			expected: scopeLevelLimited,
		},
		{
			desc:     "empty prefix filter without rate limit scope",
			scopes:   "read write",
			config:   func(scopes *dynamic.NeonAPIRateLimitScopes) { scopes.PrefixFilter = []string{} },
			expected: scopeLevelNone,
		},
		{
			desc:     "service scope",
			scopes:   "read test-token",
			expected: scopeLevelUnlimited,
		},
		{
			desc:     "unlimited scope",
			scopes:   "test-rate-unlimited",
			expected: scopeLevelUnlimited,
		},
		{
			desc:     "limited scope",
			scopes:   "test-rate-limited",
			expected: scopeLevelLimited,
		},
		{
			desc:     "service scope takes precedence over limited scope",
			scopes:   "test-rate-limited test-token",
			expected: scopeLevelUnlimited,
		},
		{
			desc:     "scopes separated by any whitespace",
			scopes:   "read\t test-rate-limited\n",
			expected: scopeLevelLimited,
		},
		{
			desc:   "unset scope names never match",
			scopes: "test-rate-unlimited  test-rate-limited ",
			config: func(scopes *dynamic.NeonAPIRateLimitScopes) {
				scopes.PrefixFilter = []string{""}
				scopes.ServiceScopeName = ""
				scopes.RateScopeUnlimitedName = ""
			},
			expected: scopeLevelLimited,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			scopes := newTestConfig("http://test.localhost").Scopes
			if test.config != nil {
				test.config(scopes)
			}
			rl := &neonAPIRateLimiter{scopes: scopes}

			assert.Equal(t, test.expected, rl.resolveScopeLevel(test.scopes))
		})
	}
}

func TestDoThrottle(t *testing.T) {
	testCases := []struct {
		desc      string
		reply     []string
		expected  *throttleResult
		expectErr bool
	}{
		{
			desc:     "allowed",
			reply:    []string{"0", "5", "3", "-1", "2"},
			expected: &throttleResult{totalLimit: 4, remaining: 3, reset: 2},
		},
		{
			desc:     "limited",
			reply:    []string{"1", "5", "0", "7", "9"},
			expected: &throttleResult{limit: true, totalLimit: 4, retryAfter: 7, reset: 9},
		},
		{
			desc:      "unexpected reply length",
			reply:     []string{"0", "5"},
			expectErr: true,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			redisMock := newMockRedis()
			redisMock.throttleReply = test.reply

			result, err := doThrottle(t.Context(), redisMock, "key", 4, 10, 60, 1)
			if test.expectErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.expected, result)
		})
	}
}

func TestResolveRedisTLSSettings(t *testing.T) {
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, []byte("ca from file"), 0o600))

	testCases := []struct {
		desc     string
		config   *dynamic.NeonAPIRateLimitRedisTls
		expected redisTLSSettings
	}{
		{
			desc:     "nil config",
			expected: redisTLSSettings{},
		},
		{
			desc:     "no CA",
			config:   &dynamic.NeonAPIRateLimitRedisTls{},
			expected: redisTLSSettings{},
		},
		{
			desc:     "CA defaults to verify",
			config:   &dynamic.NeonAPIRateLimitRedisTls{Ca: "inline ca"},
			expected: redisTLSSettings{verify: true, ca: "inline ca"},
		},
		{
			desc:     "CA with verify disabled",
			config:   &dynamic.NeonAPIRateLimitRedisTls{Ca: "inline ca", Verify: new(false)},
			expected: redisTLSSettings{ca: "inline ca"},
		},
		{
			desc:     "verify without CA",
			config:   &dynamic.NeonAPIRateLimitRedisTls{Verify: new(true)},
			expected: redisTLSSettings{verify: true},
		},
		{
			desc:     "CA from file",
			config:   &dynamic.NeonAPIRateLimitRedisTls{Ca: caFile},
			expected: redisTLSSettings{verify: true, ca: "ca from file"},
		},
		{
			desc:     "mTLS",
			config:   &dynamic.NeonAPIRateLimitRedisTls{UseMTls: true, Cert: "cert", Key: "key"},
			expected: redisTLSSettings{cert: "cert", key: "key"},
		},
		{
			desc:     "cert and key ignored without mTLS",
			config:   &dynamic.NeonAPIRateLimitRedisTls{Cert: "cert", Key: "key"},
			expected: redisTLSSettings{},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			settings, err := resolveRedisTLSSettings(test.config)
			require.NoError(t, err)
			assert.Equal(t, test.expected, settings)
		})
	}
}

func TestSharedRedisClient(t *testing.T) {
	newConfig := func(database int) *dynamic.NeonAPIRateLimitRedis {
		config := &dynamic.NeonAPIRateLimitRedis{}
		config.SetDefaults()
		config.Host = "127.0.0.1"
		config.Port = 1
		config.Password = "test-value"
		config.Database = database
		return config
	}

	client, err := sharedRedisClient(newConfig(1))
	require.NoError(t, err)
	t.Cleanup(func() { closeSharedRedisClient(t, client) })

	sameClient, err := sharedRedisClient(newConfig(1))
	require.NoError(t, err)
	assert.Same(t, client, sameClient)

	otherClient, err := sharedRedisClient(newConfig(2))
	require.NoError(t, err)
	t.Cleanup(func() { closeSharedRedisClient(t, otherClient) })
	assert.NotSame(t, client, otherClient)
}

func closeSharedRedisClient(t *testing.T, client *redis.Client) {
	t.Helper()

	redisClientsMu.Lock()
	defer redisClientsMu.Unlock()

	for key, c := range redisClients {
		if c == client {
			delete(redisClients, key)
		}
	}
	assert.NoError(t, client.Close())
}

// newTestRequest returns a request from testRemoteIP, instead of the documentation IP set by httptest.
func newTestRequest(method, target string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = testRemoteIP + ":1234"
	return req
}

func throttleKey(id string) string {
	return "traefik:throttle:" + testKeyPrefix + ":" + id
}

func sharedThrottleKey(name string) string {
	return "traefik:throttle-shared:" + testKeyPrefix + ":" + name
}

func tokenCacheKey(token string) string {
	return "traefik:token:" + testKeyPrefix + ":" + token
}

func newTestConfig(authURL string) dynamic.NeonAPIRateLimit {
	config := dynamic.NeonAPIRateLimit{}
	config.SetDefaults()
	config.Burst = 1
	config.TokenBurst = 4
	config.TokenHeader = testTokenHeader
	config.TokenQueryParam = "exampleQueryParam"
	config.Scopes.ClaimName = "scope"
	config.Scopes.PrefixFilter = []string{"test-"}
	config.Scopes.ServiceScopeName = "test-token"
	config.Scopes.RateScopeUnlimitedName = "test-rate-unlimited"
	config.Scopes.RateScopeLimitedName = "test-rate-limited"
	config.Redis.Host = "localhost"
	config.Redis.Password = "test-example"
	config.Redis.KeyPrefix = testKeyPrefix
	config.AuthService.ServiceUrl = authURL
	config.AuthService.TokenVerifyEndpoint = "/test-endpoint"
	config.AuthService.TokenHeader = testTokenHeader
	return config
}

func newTestRateLimiter(t *testing.T, config dynamic.NeonAPIRateLimit) (*neonAPIRateLimiter, *mockRedis) {
	t.Helper()

	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	})
	rl, err := newNeonAPIRateLimiter(t.Context(), next, config, "test")
	require.NoError(t, err)

	redisMock := newMockRedis()
	rl.redis.setClient(redisMock)
	return rl, redisMock
}

type testAuthService struct {
	*httptest.Server

	calls atomic.Int64
}

func newTestAuthService(t *testing.T, reject bool) *testAuthService {
	t.Helper()

	auth := &testAuthService{}
	auth.Server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		auth.calls.Add(1)
		if reject || req.URL.Path != "/test-endpoint" || req.Header.Get(testTokenHeader) == "" {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		rw.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(auth.Close)
	return auth
}

func tokenWithScope(scope any) func(t *testing.T) string {
	return func(t *testing.T) string {
		t.Helper()

		claims := map[string]any{"sub": "example"}
		if scope != nil {
			claims["scope"] = scope
		}
		return newTestToken(t, claims)
	}
}

func newTestToken(t *testing.T, claims map[string]any) string {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.HS256,
		Key:       []byte("0123456789abcdef0123456789abcdef"),
	}, nil)
	require.NoError(t, err)

	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return token
}

type mockRedisValue struct {
	value string
	ttl   time.Duration
}

// mockRedis stores values in memory and implements CL.THROTTLE as a fixed window,
// which is enough to observe the rate limiting decisions of the middleware.
type mockRedis struct {
	mu            sync.Mutex
	values        map[string]mockRedisValue
	used          map[string]int64
	throttleCalls [][]any
	accessedKeys  []string
	writtenValues []string

	getErr        error
	setErr        error
	throttleErr   error
	throttleReply []string
	// echoKey adds the key of the command to the errors, as some Redis errors could.
	echoKey bool
}

func newMockRedis() *mockRedis {
	return &mockRedis{
		values: make(map[string]mockRedisValue),
		used:   make(map[string]int64),
	}
}

func (m *mockRedis) Get(_ context.Context, key string) *redis.StringCmd {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.accessedKeys = append(m.accessedKeys, key)
	if m.getErr != nil {
		return redis.NewStringResult("", m.commandErr(m.getErr, key))
	}
	v, ok := m.values[key]
	if !ok {
		return redis.NewStringResult("", redis.Nil)
	}
	return redis.NewStringResult(v.value, nil)
}

func (m *mockRedis) Set(_ context.Context, key string, value any, expiration time.Duration) *redis.StatusCmd {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.accessedKeys = append(m.accessedKeys, key)
	m.writtenValues = append(m.writtenValues, value.(string))
	if m.setErr != nil {
		return redis.NewStatusResult("", m.commandErr(m.setErr, key))
	}
	m.values[key] = mockRedisValue{value: value.(string), ttl: expiration}
	return redis.NewStatusResult("OK", nil)
}

func (m *mockRedis) Process(_ context.Context, cmd redis.Cmder) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	args := cmd.Args()
	if len(args) != 6 || args[0] != redisClThrottleCmd {
		err := errors.New("unexpected command")
		cmd.SetErr(err)
		return err
	}
	m.throttleCalls = append(m.throttleCalls, args)
	m.accessedKeys = append(m.accessedKeys, args[1].(string))

	if m.throttleErr != nil {
		err := m.commandErr(m.throttleErr, args[1].(string))
		cmd.SetErr(err)
		return err
	}

	sliceCmd := cmd.(*redis.StringSliceCmd)
	if m.throttleReply != nil {
		sliceCmd.SetVal(m.throttleReply)
		return nil
	}

	key := args[1].(string)
	limit := args[2].(int64) + 1
	weight := args[5].(int64)
	if m.used[key]+weight > limit {
		sliceCmd.SetVal([]string{"1", strconv.FormatInt(limit, 10), "0", "10", "60"})
		return nil
	}
	m.used[key] += weight
	sliceCmd.SetVal([]string{"0", strconv.FormatInt(limit, 10), strconv.FormatInt(limit-m.used[key], 10), "-1", "60"})
	return nil
}

func (m *mockRedis) set(key, value string, ttl time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.values[key] = mockRedisValue{value: value, ttl: ttl}
}

func (m *mockRedis) value(key string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	v, ok := m.values[key]
	return v.value, ok
}

func (m *mockRedis) ttl(key string) (time.Duration, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	v, ok := m.values[key]
	return v.ttl, ok
}

func (m *mockRedis) commandErr(err error, key string) error {
	if m.echoKey {
		return fmt.Errorf("%w: %s", err, key)
	}
	return err
}

// accessed returns the keys of all the commands sent by the middleware.
func (m *mockRedis) accessed() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	return slices.Clone(m.accessedKeys)
}

// written returns the values of all the commands sent by the middleware, including deleted ones.
func (m *mockRedis) written() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	return slices.Clone(m.writtenValues)
}

func (m *mockRedis) keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	var keys []string
	for key := range m.values {
		keys = append(keys, key)
	}
	return keys
}

func (m *mockRedis) throttleKeys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	var keys []string
	for _, args := range m.throttleCalls {
		keys = append(keys, args[1].(string))
	}
	return keys
}

func (m *mockRedis) lastThrottleArgs() []int64 {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.throttleCalls) == 0 {
		return nil
	}
	var values []int64
	for _, arg := range m.throttleCalls[len(m.throttleCalls)-1][2:] {
		values = append(values, arg.(int64))
	}
	return values
}
