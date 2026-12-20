package neonapiratelimiter

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
)

func TestSensitiveHeaders(t *testing.T) {
	testCases := []struct {
		desc         string
		tokenHeaders []string
		expected     []string
	}{
		{
			desc:     "credential headers",
			expected: []string{"Authorization", "Cookie", "Proxy-Authorization", "Set-Cookie"},
		},
		{
			desc:         "token headers",
			tokenHeaders: []string{"x-test-header", "", "X-Test-Auth-Header", "X-TEST-HEADER"},
			expected:     []string{"Authorization", "Cookie", "Proxy-Authorization", "Set-Cookie", "X-Test-Auth-Header", "X-Test-Header"},
		},
		{
			desc:         "token header holding credentials",
			tokenHeaders: []string{"authorization"},
			expected:     []string{"Authorization", "Cookie", "Proxy-Authorization", "Set-Cookie"},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, test.expected, sensitiveHeaders(test.tokenHeaders...))
		})
	}
}

func TestRedactHeaders(t *testing.T) {
	headers := http.Header{
		"Authorization": {"Bearer test-value"},
		"Set-Cookie":    {"session=test-value", "other=test-value"},
		"X-Test-Header": {"test-value"},
		"X-Request-Id":  {"request-id"},
	}

	redacted := redactHeaders(headers, sensitiveHeaders("X-Test-Header"))

	assert.Equal(t, http.Header{
		"Authorization": {"REDACTED"},
		"Set-Cookie":    {"REDACTED", "REDACTED"},
		"X-Test-Header": {"REDACTED"},
		"X-Request-Id":  {"request-id"},
	}, redacted)
	assert.Equal(t, []string{"Bearer test-value"}, headers["Authorization"])
	assert.Nil(t, redactHeaders(nil, sensitiveHeaders()))
}

func TestRedactError(t *testing.T) {
	testCases := []struct {
		desc            string
		err             error
		sensitiveValues []string
		expected        string
	}{
		{
			desc:            "sensitive value",
			err:             errors.New("NOPERM no access to traefik:token:prefix:test-value"),
			sensitiveValues: []string{"traefik:token:prefix:test-value"},
			expected:        "NOPERM no access to REDACTED",
		},
		{
			desc:            "repeated sensitive values",
			err:             errors.New("test-value and test-source, test-key"),
			sensitiveValues: []string{"test-value", "", "test-source", "test-key"},
			expected:        "REDACTED and REDACTED, REDACTED",
		},
		{
			desc:            "wrapped error",
			err:             fmt.Errorf("%w: test-key", redis.Nil),
			sensitiveValues: []string{"test-key"},
			expected:        "redis: nil: REDACTED",
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			err := redactError(test.err, test.sensitiveValues...)

			assert.EqualError(t, err, test.expected)
			assert.ErrorIs(t, err, test.err)
		})
	}
}

func TestRedactError_unchanged(t *testing.T) {
	err := errors.New("connection refused")

	assert.Same(t, err, redactError(err, "test-key"))
	assert.NoError(t, redactError(nil, "test-key"))
}
