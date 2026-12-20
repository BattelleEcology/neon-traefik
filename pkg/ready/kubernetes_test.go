package ready_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/provider"
	"github.com/traefik/traefik/v3/pkg/provider/kubernetes/crd"
	"github.com/traefik/traefik/v3/pkg/provider/kubernetes/gateway"
	"github.com/traefik/traefik/v3/pkg/provider/kubernetes/ingress"
	ingressnginx "github.com/traefik/traefik/v3/pkg/provider/kubernetes/ingress-nginx"
	"github.com/traefik/traefik/v3/pkg/provider/kubernetes/knative"
	"github.com/traefik/traefik/v3/pkg/safe"
)

// An API server without any resource never triggers an informer event,
// so the providers must send their configuration once their caches are synced.
func TestKubernetesProvidersSendInitialConfiguration(t *testing.T) {
	// Otherwise, the providers would use the cluster the tests run in, or the one of the kubeconfig.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	t.Setenv("KUBECONFIG", "")

	endpoint := newEmptyAPIServer(t)

	gatewayProvider := &gateway.Provider{}
	gatewayProvider.SetDefaults()
	gatewayProvider.Endpoint = endpoint

	ingressNGINXProvider := &ingressnginx.Provider{}
	ingressNGINXProvider.SetDefaults()
	ingressNGINXProvider.Endpoint = endpoint

	testCases := []struct {
		desc     string
		provider provider.InitialConfigurationProvider
	}{
		{
			desc:     "Kubernetes CRD",
			provider: &crd.Provider{Endpoint: endpoint},
		},
		{
			desc:     "Kubernetes Ingress",
			provider: &ingress.Provider{Endpoint: endpoint},
		},
		{
			desc:     "Kubernetes Ingress NGINX",
			provider: ingressNGINXProvider,
		},
		{
			desc:     "Kubernetes Gateway",
			provider: gatewayProvider,
		},
		{
			desc:     "Knative",
			provider: &knative.Provider{Endpoint: endpoint},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			require.NoError(t, test.provider.Init())

			pool := safe.NewPool(t.Context())
			t.Cleanup(pool.Stop)

			configurationChan := make(chan dynamic.Message, 10)
			require.NoError(t, test.provider.Provide(configurationChan, pool))

			select {
			case msg := <-configurationChan:
				assert.Equal(t, test.provider.InitialConfigurationProviderName(), msg.ProviderName)
			case <-time.After(10 * time.Second):
				t.Fatal("Initial configuration not received")
			}
		})
	}
}

// newEmptyAPIServer starts a Kubernetes API server without any resource, and returns its endpoint.
func newEmptyAPIServer(t *testing.T) string {
	t.Helper()

	closing := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		query := req.URL.Query()

		switch {
		case req.Method != http.MethodGet || !isResourcePath(req.URL.Path):
			http.NotFound(rw, req)

		case query.Has("sendInitialEvents"):
			// Like API servers without watch-list support, so that informers fall back to list and watch.
			http.Error(rw, "watch-list is not supported", http.StatusBadRequest)

		case query.Get("watch") == "true":
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(rw).Flush()

			select {
			case <-req.Context().Done():
			case <-closing:
			}

		default:
			rw.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(rw, `{"metadata":{"resourceVersion":"1"},"items":[]}`)
		}
	}))

	t.Cleanup(func() {
		close(closing)
		server.Close()
	})

	return server.URL
}

// isResourcePath tells resource paths (/api/v1/services, /apis/traefik.io/v1alpha1/namespaces/default/middlewares)
// from discovery paths (/api/v1, /apis/certificates.k8s.io/v1).
func isResourcePath(path string) bool {
	segments := strings.Split(strings.Trim(path, "/"), "/")

	switch segments[0] {
	case "api":
		return len(segments) >= 3
	case "apis":
		return len(segments) >= 4
	default:
		return false
	}
}
