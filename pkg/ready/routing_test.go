package ready_test

import (
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/config/static"
	"github.com/traefik/traefik/v3/pkg/provider/traefik"
	"github.com/traefik/traefik/v3/pkg/ready"
	"github.com/traefik/traefik/v3/pkg/server/service"
)

func TestReadyEntryPoint(t *testing.T) {
	testCases := []struct {
		desc     string
		ready    *ready.Handler
		expected bool
	}{
		{
			desc:     "Internal entry point",
			ready:    &ready.Handler{EntryPoint: "traefik"},
			expected: true,
		},
		{
			desc:  "Custom entry point",
			ready: &ready.Handler{EntryPoint: "web"},
		},
		{
			desc:  "Manual routing",
			ready: &ready.Handler{EntryPoint: "traefik", ManualRouting: true},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			staticConfiguration := static.Configuration{
				Providers: &static.Providers{},
				Ready:     test.ready,
			}

			staticConfiguration.SetEffectiveConfiguration()

			_, ok := staticConfiguration.EntryPoints[static.DefaultInternalEntryPointName]
			assert.Equal(t, test.expected, ok)
		})
	}
}

func TestReadyRouter(t *testing.T) {
	testCases := []struct {
		desc     string
		ready    *ready.Handler
		expected *dynamic.Router
	}{
		{
			desc:  "Default entry point",
			ready: &ready.Handler{EntryPoint: "traefik"},
			expected: &dynamic.Router{
				EntryPoints: []string{"traefik"},
				Service:     "ready@internal",
				Priority:    math.MaxInt,
				Rule:        "Path(`/ready`)",
				RuleSyntax:  "default",
			},
		},
		{
			desc:  "Custom entry point",
			ready: &ready.Handler{EntryPoint: "web"},
			expected: &dynamic.Router{
				EntryPoints: []string{"web"},
				Service:     "ready@internal",
				Priority:    math.MaxInt,
				Rule:        "Path(`/ready`)",
				RuleSyntax:  "default",
			},
		},
		{
			desc:  "Manual routing",
			ready: &ready.Handler{EntryPoint: "traefik", ManualRouting: true},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			configurationChan := make(chan dynamic.Message, 1)
			require.NoError(t, traefik.New(static.Configuration{Ready: test.ready}).Provide(configurationChan, nil))

			configuration := (<-configurationChan).Configuration

			assert.Equal(t, test.expected, configuration.HTTP.Routers["ready"])
			assert.Equal(t, &dynamic.Service{}, configuration.HTTP.Services["ready"])
		})
	}
}

func TestReadyService(t *testing.T) {
	tracker := ready.NewTracker([]string{"internal"})

	handler := &ready.Handler{}
	handler.SetTracker(tracker)

	readyService, err := service.NewInternalHandlers(nil, nil, nil, nil, handler, nil, nil).BuildHTTP(t.Context(), "ready@internal")
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	readyService.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	tracker.ConfigurationReceived("internal", false)

	rec = httptest.NewRecorder()
	readyService.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestReadyServiceDisabled(t *testing.T) {
	_, err := service.NewInternalHandlers(nil, nil, nil, nil, nil, nil, nil).BuildHTTP(t.Context(), "ready@internal")
	require.Error(t, err)
}
