package ready_test

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/config/static"
	"github.com/traefik/traefik/v3/pkg/provider"
	"github.com/traefik/traefik/v3/pkg/provider/aggregator"
	"github.com/traefik/traefik/v3/pkg/provider/traefik"
	"github.com/traefik/traefik/v3/pkg/ready"
	"github.com/traefik/traefik/v3/pkg/safe"
	"github.com/traefik/traefik/v3/pkg/server"
	th "github.com/traefik/traefik/v3/pkg/testhelpers"
)

func TestReadiness(t *testing.T) {
	release := make(chan struct{})

	providerAggregator := aggregator.NewProviderAggregator(static.Providers{})
	require.NoError(t, providerAggregator.AddProvider(traefik.New(static.Configuration{})))
	require.NoError(t, providerAggregator.AddProvider(&messagesProvider{
		name:     "kubernetescrd",
		release:  release,
		messages: []dynamic.Message{routerMessage("kubernetescrd")},
	}))

	tracker := ready.NewTracker(providerAggregator.InitialConfigurationProviderNames())
	startWatcher(t, providerAggregator, "internal", tracker, nil)

	require.Eventually(t, func() bool {
		notReceived, notApplied := tracker.Pending()
		return slices.Equal(notReceived, []string{"kubernetescrd"}) && len(notApplied) == 0
	}, time.Second, 10*time.Millisecond)
	assert.False(t, tracker.Ready())

	close(release)

	require.Eventually(t, tracker.Ready, time.Second, 10*time.Millisecond)
}

func TestReadinessWaitsForListeners(t *testing.T) {
	listenerCalled := make(chan struct{})
	listenerRelease := make(chan struct{})

	tracker := ready.NewTracker([]string{"kubernetescrd"})
	pvd := &messagesProvider{messages: []dynamic.Message{routerMessage("kubernetescrd")}}
	startWatcher(t, pvd, "", tracker, func(dynamic.Configuration) {
		close(listenerCalled)
		<-listenerRelease
	})

	releaseListener := sync.OnceFunc(func() { close(listenerRelease) })
	t.Cleanup(releaseListener)

	select {
	case <-listenerCalled:
	case <-time.After(time.Second):
		t.Fatal("Configuration listener not called")
	}

	assert.False(t, tracker.Ready())

	releaseListener()

	require.Eventually(t, tracker.Ready, time.Second, 10*time.Millisecond)
}

func TestReadinessWithoutInitialConfiguration(t *testing.T) {
	testCases := []struct {
		desc          string
		configuration *dynamic.Configuration
	}{
		{
			desc: "Nil configuration",
		},
		{
			desc:          "Empty configuration",
			configuration: &dynamic.Configuration{},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			tracker := ready.NewTracker([]string{"kubernetescrd"})
			pvd := &messagesProvider{messages: []dynamic.Message{{ProviderName: "kubernetescrd", Configuration: test.configuration}}}
			startWatcher(t, pvd, "", tracker, nil)

			require.Eventually(t, tracker.Ready, time.Second, 10*time.Millisecond)
		})
	}
}

func startWatcher(t *testing.T, pvd provider.Provider, requiredProvider string, tracker *ready.Tracker, listener func(dynamic.Configuration)) {
	t.Helper()

	routinesPool := safe.NewPool(t.Context())

	watcher := server.NewConfigurationWatcher(routinesPool, pvd, []string{}, requiredProvider, false)
	watcher.SetReadinessTracker(tracker)
	if listener != nil {
		watcher.AddListener(listener)
	}

	// The routines must stop before the watcher closes the channels they send to.
	t.Cleanup(watcher.Stop)
	t.Cleanup(routinesPool.Stop)

	watcher.Start()
}

// messagesProvider sends its messages once released, or right away when release is nil.
type messagesProvider struct {
	name     string
	release  <-chan struct{}
	messages []dynamic.Message
}

func (p *messagesProvider) Init() error {
	return nil
}

func (p *messagesProvider) Provide(configurationChan chan<- dynamic.Message, pool *safe.Pool) error {
	pool.GoCtx(func(ctx context.Context) {
		if p.release != nil {
			select {
			case <-ctx.Done():
				return
			case <-p.release:
			}
		}

		for _, message := range p.messages {
			select {
			case <-ctx.Done():
				return
			case configurationChan <- message:
			}
		}
	})

	return nil
}

func (p *messagesProvider) InitialConfigurationProviderName() string {
	return p.name
}

func routerMessage(providerName string) dynamic.Message {
	return dynamic.Message{
		ProviderName: providerName,
		Configuration: &dynamic.Configuration{
			HTTP: th.BuildConfiguration(
				th.WithRouters(th.WithRouter("router", th.WithEntryPoints("web"), th.WithServiceName("service"))),
			),
		},
	}
}
