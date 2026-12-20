package ready

import (
	"slices"
	"sync"

	"github.com/rs/zerolog/log"
)

type providerState int

const (
	awaitingConfiguration providerState = iota
	awaitingApply
	// done also covers a provider whose initial configuration had nothing to apply.
	done
)

// Tracker tracks the initial configuration of the providers that readiness waits for.
// Readiness is latched: once every expected provider is done, later configurations no longer affect it.
type Tracker struct {
	mu        sync.RWMutex
	providers map[string]providerState
	ready     bool
}

// NewTracker creates a Tracker that waits for the given providers.
// A Tracker without any provider is never ready, which cannot happen in Traefik as the internal provider is always expected.
func NewTracker(providerNames []string) *Tracker {
	providers := make(map[string]providerState, len(providerNames))
	for _, name := range providerNames {
		providers[name] = awaitingConfiguration
	}

	return &Tracker{providers: providers}
}

// ConfigurationReceived records a configuration sent by a provider.
// Only the first configuration of a provider matters, and it must be applied unless it is empty.
func (t *Tracker) ConfigurationReceived(providerName string, requiresApply bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	state, ok := t.providers[providerName]
	if t.ready || !ok || state != awaitingConfiguration {
		return
	}

	if requiresApply {
		t.providers[providerName] = awaitingApply
		return
	}

	t.providers[providerName] = done
	t.refresh()
}

// ConfigurationApplied records that the configurations of the given providers went through all the configuration listeners.
func (t *Tracker) ConfigurationApplied(providerNames []string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.ready {
		return
	}

	for _, name := range providerNames {
		if t.providers[name] == awaitingApply {
			t.providers[name] = done
		}
	}

	t.refresh()
}

// Ready reports whether every expected provider is done.
func (t *Tracker) Ready() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return t.ready
}

// Pending returns the providers whose initial configuration has not been received yet,
// and the ones whose initial configuration has not been applied yet.
func (t *Tracker) Pending() (notReceived, notApplied []string) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	for name, state := range t.providers {
		switch state {
		case awaitingConfiguration:
			notReceived = append(notReceived, name)
		case awaitingApply:
			notApplied = append(notApplied, name)
		}
	}

	slices.Sort(notReceived)
	slices.Sort(notApplied)

	return notReceived, notApplied
}

// refresh latches readiness once every expected provider is done.
// The caller must hold t.mu for writing.
func (t *Tracker) refresh() {
	if len(t.providers) == 0 {
		return
	}

	for _, state := range t.providers {
		if state != done {
			return
		}
	}

	t.ready = true

	log.Info().Msg("Traefik is ready")
}
