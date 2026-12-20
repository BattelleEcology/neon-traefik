// Package ready implements the ready@internal service,
// which reports whether Traefik has applied the initial configuration of its providers.
package ready

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"

	"github.com/rs/zerolog/log"
)

// Handler is the ready install configuration, and the handler of the ready@internal service.
type Handler struct {
	EntryPoint    string `description:"EntryPoint" json:"entryPoint,omitempty" toml:"entryPoint,omitempty" yaml:"entryPoint,omitempty" export:"true"`
	ManualRouting bool   `description:"Manual routing" json:"manualRouting,omitempty" toml:"manualRouting,omitempty" yaml:"manualRouting,omitempty" export:"true"`

	tracker     *Tracker
	terminating atomic.Bool
}

// SetDefaults sets the default values.
func (h *Handler) SetDefaults() {
	h.EntryPoint = "traefik"
}

// SetTracker sets the tracker the handler reports the readiness of.
func (h *Handler) SetTracker(tracker *Tracker) {
	h.tracker = tracker
}

// WithContext makes the handler report Traefik as not ready once ctx is done,
// so that load balancers stop sending requests to Traefik during its graceful shutdown.
func (h *Handler) WithContext(ctx context.Context) {
	go func() {
		<-ctx.Done()
		h.terminating.Store(true)
	}()
}

type status struct {
	Ready            bool     `json:"ready"`
	Terminating      bool     `json:"terminating,omitempty"`
	PendingProviders []string `json:"pendingProviders,omitempty"`
	PendingApply     []string `json:"pendingApply,omitempty"`
}

func (h *Handler) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	var st status
	if h.tracker != nil {
		st.Ready = h.tracker.Ready()
		if !st.Ready {
			st.PendingProviders, st.PendingApply = h.tracker.Pending()
		}
	}

	if h.terminating.Load() {
		st.Ready = false
		st.Terminating = true
	}

	rw.Header().Set("Content-Type", "application/json")

	if st.Ready {
		rw.WriteHeader(http.StatusOK)
	} else {
		rw.WriteHeader(http.StatusServiceUnavailable)
	}

	if req.Method == http.MethodHead {
		return
	}

	if err := json.NewEncoder(rw).Encode(st); err != nil {
		log.Ctx(req.Context()).Debug().Err(err).Msg("Unable to write the ready response")
	}
}
