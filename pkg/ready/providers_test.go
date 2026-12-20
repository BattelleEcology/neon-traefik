package ready_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/config/static"
	"github.com/traefik/traefik/v3/pkg/plugins"
	"github.com/traefik/traefik/v3/pkg/provider"
	"github.com/traefik/traefik/v3/pkg/provider/acme"
	"github.com/traefik/traefik/v3/pkg/provider/aggregator"
	"github.com/traefik/traefik/v3/pkg/provider/consulcatalog"
	"github.com/traefik/traefik/v3/pkg/provider/docker"
	"github.com/traefik/traefik/v3/pkg/provider/ecs"
	"github.com/traefik/traefik/v3/pkg/provider/file"
	"github.com/traefik/traefik/v3/pkg/provider/http"
	"github.com/traefik/traefik/v3/pkg/provider/kubernetes/crd"
	"github.com/traefik/traefik/v3/pkg/provider/kubernetes/gateway"
	"github.com/traefik/traefik/v3/pkg/provider/kubernetes/ingress"
	ingressnginx "github.com/traefik/traefik/v3/pkg/provider/kubernetes/ingress-nginx"
	"github.com/traefik/traefik/v3/pkg/provider/kubernetes/knative"
	"github.com/traefik/traefik/v3/pkg/provider/kv/consul"
	"github.com/traefik/traefik/v3/pkg/provider/kv/etcd"
	"github.com/traefik/traefik/v3/pkg/provider/kv/redis"
	"github.com/traefik/traefik/v3/pkg/provider/kv/zk"
	"github.com/traefik/traefik/v3/pkg/provider/nomad"
	"github.com/traefik/traefik/v3/pkg/provider/rest"
	"github.com/traefik/traefik/v3/pkg/provider/tailscale"
	"github.com/traefik/traefik/v3/pkg/provider/traefik"
	"github.com/traefik/traefik/v3/pkg/safe"
)

// A provider that readiness waits for by mistake keeps Traefik from becoming ready,
// and a provider that readiness does not wait for by mistake lets Traefik become ready without its configuration.
func TestInitialConfigurationProviderName(t *testing.T) {
	testCases := []struct {
		desc     string
		provider provider.Provider
		// expected is empty for the providers that readiness does not wait for.
		expected string
	}{
		{
			desc:     "Internal",
			provider: traefik.New(static.Configuration{}),
			expected: "internal",
		},
		{
			desc:     "File",
			provider: &file.Provider{},
			expected: "file",
		},
		{
			desc:     "Docker",
			provider: &docker.Provider{},
			expected: "docker",
		},
		{
			desc:     "Docker Swarm",
			provider: &docker.SwarmProvider{},
			expected: "swarm",
		},
		{
			desc:     "Kubernetes Ingress",
			provider: &ingress.Provider{},
			expected: "kubernetes",
		},
		{
			desc:     "Kubernetes Ingress NGINX",
			provider: &ingressnginx.Provider{},
			expected: "kubernetesingressnginx",
		},
		{
			desc:     "Kubernetes CRD",
			provider: &crd.Provider{},
			expected: "kubernetescrd",
		},
		{
			desc:     "Kubernetes Gateway",
			provider: &gateway.Provider{},
			expected: "kubernetesgateway",
		},
		{
			desc:     "Knative",
			provider: &knative.Provider{},
			expected: "knative",
		},
		{
			desc:     "ECS",
			provider: &ecs.Provider{},
			expected: "ecs",
		},
		{
			desc:     "Consul Catalog",
			provider: (&consulcatalog.ProviderBuilder{}).BuildProviders()[0],
			expected: "consulcatalog",
		},
		{
			desc:     "Consul Catalog with namespace",
			provider: (&consulcatalog.ProviderBuilder{Namespaces: []string{"foo"}}).BuildProviders()[0],
			expected: "consulcatalog-foo",
		},
		{
			desc:     "Nomad",
			provider: (&nomad.ProviderBuilder{}).BuildProviders()[0],
			expected: "nomad",
		},
		{
			desc:     "Nomad with namespace",
			provider: (&nomad.ProviderBuilder{Namespaces: []string{"foo"}}).BuildProviders()[0],
			expected: "nomad-foo",
		},
		{
			desc:     "Consul",
			provider: (&consul.ProviderBuilder{}).BuildProviders()[0],
			expected: "consul",
		},
		{
			desc:     "Consul with namespace",
			provider: (&consul.ProviderBuilder{Namespaces: []string{"foo"}}).BuildProviders()[0],
			expected: "consul-foo",
		},
		{
			desc:     "etcd",
			provider: &etcd.Provider{},
			expected: "etcd",
		},
		{
			desc:     "Redis",
			provider: &redis.Provider{},
			expected: "redis",
		},
		{
			desc:     "ZooKeeper",
			provider: &zk.Provider{},
			expected: "zookeeper",
		},
		{
			desc:     "HTTP",
			provider: &http.Provider{},
			expected: "http",
		},
		{
			desc:     "ACME",
			provider: &acme.Provider{ResolverName: "foo"},
			expected: "foo.acme",
		},
		{
			desc:     "REST",
			provider: &rest.Provider{},
		},
		{
			desc:     "ACME TLS challenge",
			provider: acme.NewChallengeTLSALPN(),
		},
		{
			desc:     "Tailscale",
			provider: &tailscale.Provider{ResolverName: "foo"},
		},
		{
			desc:     "Plugin",
			provider: &plugins.Provider{},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			initialProvider, ok := test.provider.(provider.InitialConfigurationProvider)
			if test.expected == "" {
				assert.False(t, ok)
				return
			}

			require.True(t, ok)
			assert.Equal(t, test.expected, initialProvider.InitialConfigurationProviderName())
		})
	}
}

func TestInitialConfigurationProviderNames(t *testing.T) {
	providerAggregator := aggregator.NewProviderAggregator(static.Providers{
		File:          &file.Provider{Directory: t.TempDir()},
		Rest:          &rest.Provider{},
		KubernetesCRD: &crd.Provider{},
		// gatewayClass and labelSelector are mutually exclusive, so the provider fails to initialize.
		KubernetesGateway: &gateway.Provider{GatewayClass: "traefik", LabelSelector: "app=traefik"},
	})
	require.NoError(t, providerAggregator.AddProvider(traefik.New(static.Configuration{})))
	require.Error(t, providerAggregator.AddProvider(&unnamedFailingProvider{}))

	expected := []string{
		"*ready_test.unnamedFailingProvider",
		"file",
		"internal",
		"kubernetescrd",
		"kubernetesgateway",
	}
	assert.Equal(t, expected, providerAggregator.InitialConfigurationProviderNames())
}

// unnamedFailingProvider fails to initialize before knowing its name.
type unnamedFailingProvider struct{}

func (p *unnamedFailingProvider) Init() error {
	return errors.New("init failed")
}

func (p *unnamedFailingProvider) Provide(chan<- dynamic.Message, *safe.Pool) error {
	return nil
}

func (p *unnamedFailingProvider) InitialConfigurationProviderName() string {
	return ""
}
