package ready

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
)

func TestHandler(t *testing.T) {
	waitingTracker := NewTracker([]string{"internal", "kubernetescrd"})
	waitingTracker.ConfigurationReceived("internal", true)

	readyTracker := NewTracker([]string{"internal"})
	readyTracker.ConfigurationReceived("internal", false)

	testCases := []struct {
		desc           string
		tracker        *Tracker
		terminating    bool
		expectedStatus int
		expectedBody   string
	}{
		{
			desc:           "Without tracker",
			expectedStatus: http.StatusServiceUnavailable,
			expectedBody:   `{"ready":false}`,
		},
		{
			desc:           "Waiting for providers",
			tracker:        waitingTracker,
			expectedStatus: http.StatusServiceUnavailable,
			expectedBody:   `{"ready":false,"pendingProviders":["kubernetescrd"],"pendingApply":["internal"]}`,
		},
		{
			desc:           "Ready",
			tracker:        readyTracker,
			expectedStatus: http.StatusOK,
			expectedBody:   `{"ready":true}`,
		},
		{
			desc:           "Terminating",
			tracker:        readyTracker,
			terminating:    true,
			expectedStatus: http.StatusServiceUnavailable,
			expectedBody:   `{"ready":false,"terminating":true}`,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			handler := &Handler{}
			handler.SetTracker(test.tracker)
			handler.terminating.Store(test.terminating)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))

			assert.Equal(t, test.expectedStatus, rec.Code)
			assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
			assert.JSONEq(t, test.expectedBody, rec.Body.String())
		})
	}
}

func TestHandlerHeadRequest(t *testing.T) {
	tracker := NewTracker([]string{"internal"})
	tracker.ConfigurationReceived("internal", false)

	handler := &Handler{}
	handler.SetTracker(tracker)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/ready", nil))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, rec.Body.String())
}

func TestHandlerWithContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tracker := NewTracker([]string{"internal"})
		tracker.ConfigurationReceived("internal", false)

		handler := &Handler{}
		handler.SetTracker(tracker)

		ctx, cancel := context.WithCancel(t.Context())
		handler.WithContext(ctx)

		synctest.Wait()
		assert.False(t, handler.terminating.Load())

		cancel()

		synctest.Wait()
		assert.True(t, handler.terminating.Load())
	})
}
