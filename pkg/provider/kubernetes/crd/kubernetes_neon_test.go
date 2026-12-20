package crd

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ptypes "github.com/traefik/paerser/types"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	traefikv1alpha1 "github.com/traefik/traefik/v3/pkg/provider/kubernetes/crd/traefikio/v1alpha1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func TestCopyNeonAPIRateLimit(t *testing.T) {
	testCases := []struct {
		desc      string
		in        *traefikv1alpha1.NeonAPIRateLimit
		expected  func(expected *dynamic.NeonAPIRateLimit)
		expectErr bool
	}{
		{
			desc:     "defaults",
			in:       &traefikv1alpha1.NeonAPIRateLimit{},
			expected: func(expected *dynamic.NeonAPIRateLimit) {},
		},
		{
			desc: "token rate limit disabled",
			in: &traefikv1alpha1.NeonAPIRateLimit{
				ApplyTokenRateLimit: new(false),
			},
			expected: func(expected *dynamic.NeonAPIRateLimit) {
				expected.ApplyTokenRateLimit = false
			},
		},
		{
			desc: "strict rate limit",
			in: &traefikv1alpha1.NeonAPIRateLimit{
				StrictRateLimit: true,
			},
			expected: func(expected *dynamic.NeonAPIRateLimit) {
				expected.StrictRateLimit = true
			},
		},
		{
			desc: "request header source criterion",
			in: &traefikv1alpha1.NeonAPIRateLimit{
				SourceCriterion: &dynamic.SourceCriterion{RequestHeaderName: "X-Client"},
			},
			expected: func(expected *dynamic.NeonAPIRateLimit) {
				expected.SourceCriterion = &dynamic.SourceCriterion{RequestHeaderName: "X-Client"}
			},
		},
		{
			desc: "request host source criterion",
			in: &traefikv1alpha1.NeonAPIRateLimit{
				SourceCriterion: &dynamic.SourceCriterion{RequestHost: true},
			},
			expected: func(expected *dynamic.NeonAPIRateLimit) {
				expected.SourceCriterion = &dynamic.SourceCriterion{RequestHost: true}
			},
		},
		{
			desc: "IP strategy source criterion",
			in: &traefikv1alpha1.NeonAPIRateLimit{
				SourceCriterion: &dynamic.SourceCriterion{
					IPStrategy: &dynamic.IPStrategy{
						Depth:       2,
						ExcludedIPs: []string{"10.0.0.0/8"},
						IPv6Subnet:  new(64),
					},
				},
			},
			expected: func(expected *dynamic.NeonAPIRateLimit) {
				expected.SourceCriterion = &dynamic.SourceCriterion{
					IPStrategy: &dynamic.IPStrategy{
						Depth:       2,
						ExcludedIPs: []string{"10.0.0.0/8"},
						IPv6Subnet:  new(64),
					},
				}
			},
		},
		{
			desc: "Redis TLS",
			in: &traefikv1alpha1.NeonAPIRateLimit{
				Redis: &traefikv1alpha1.NeonAPIRateLimitRedis{
					UseTls: true,
					Tls: &traefikv1alpha1.NeonAPIRateLimitRedisTls{
						Verify:  new(false),
						UseMTls: true,
					},
				},
			},
			expected: func(expected *dynamic.NeonAPIRateLimit) {
				expected.Redis.UseTls = true
				expected.Redis.Tls.Verify = new(false)
				expected.Redis.Tls.UseMTls = true
			},
		},
		{
			desc: "Redis tracing",
			in: &traefikv1alpha1.NeonAPIRateLimit{
				Redis: &traefikv1alpha1.NeonAPIRateLimitRedis{Tracing: true},
			},
			expected: func(expected *dynamic.NeonAPIRateLimit) {
				expected.Redis.Tracing = true
			},
		},
		{
			desc: "auth service without retry",
			in: &traefikv1alpha1.NeonAPIRateLimit{
				AuthService: &traefikv1alpha1.NeonAPIRateLimitAuthService{
					ServiceUrl:          "http://auth.localhost",
					TokenVerifyEndpoint: "/verify",
					TokenHeader:         "X-Test-Token",
					Tracing:             true,
				},
			},
			expected: func(expected *dynamic.NeonAPIRateLimit) {
				expected.AuthService.ServiceUrl = "http://auth.localhost"
				expected.AuthService.TokenVerifyEndpoint = "/verify"
				expected.AuthService.TokenHeader = "X-Test-Token"
				expected.AuthService.Tracing = true
			},
		},
		{
			desc: "auth service retry",
			in: &traefikv1alpha1.NeonAPIRateLimit{
				AuthService: &traefikv1alpha1.NeonAPIRateLimitAuthService{
					Retry: &traefikv1alpha1.NeonAPIRateLimitRetry{
						MaxAttempts:     5,
						InitialInterval: new(intstr.FromString("250ms")),
						MaxInterval:     new(intstr.FromInt32(2)),
						AttemptTimeout:  new(intstr.FromString("3s")),
					},
				},
			},
			expected: func(expected *dynamic.NeonAPIRateLimit) {
				expected.AuthService.Retry = &dynamic.NeonAPIRateLimitRetry{
					MaxAttempts:     5,
					InitialInterval: ptypes.Duration(250 * time.Millisecond),
					MaxInterval:     ptypes.Duration(2 * time.Second),
					AttemptTimeout:  ptypes.Duration(3 * time.Second),
				}
			},
		},
		{
			desc: "auth service retry with default values",
			in: &traefikv1alpha1.NeonAPIRateLimit{
				AuthService: &traefikv1alpha1.NeonAPIRateLimitAuthService{
					Retry: &traefikv1alpha1.NeonAPIRateLimitRetry{},
				},
			},
			expected: func(expected *dynamic.NeonAPIRateLimit) {},
		},
		{
			desc: "invalid auth service retry interval",
			in: &traefikv1alpha1.NeonAPIRateLimit{
				AuthService: &traefikv1alpha1.NeonAPIRateLimitAuthService{
					Retry: &traefikv1alpha1.NeonAPIRateLimitRetry{
						InitialInterval: new(intstr.FromString("soon")),
					},
				},
			},
			expectErr: true,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			out := &dynamic.NeonAPIRateLimit{}
			out.SetDefaults()
			err := copyNeonAPIRateLimit(test.in, out)
			if test.expectErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)

			expected := &dynamic.NeonAPIRateLimit{}
			expected.SetDefaults()
			test.expected(expected)

			assert.Equal(t, expected, out)
		})
	}
}
