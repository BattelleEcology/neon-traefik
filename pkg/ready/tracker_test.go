package ready

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTracker(t *testing.T) {
	testCases := []struct {
		desc                string
		record              func(tracker *Tracker)
		expectedReady       bool
		expectedNotReceived []string
		expectedNotApplied  []string
	}{
		{
			desc:                "No configuration received",
			record:              func(*Tracker) {},
			expectedNotReceived: []string{"internal", "kubernetescrd"},
		},
		{
			desc: "Configurations received but not applied",
			record: func(tracker *Tracker) {
				tracker.ConfigurationReceived("internal", true)
				tracker.ConfigurationReceived("kubernetescrd", true)
			},
			expectedNotApplied: []string{"internal", "kubernetescrd"},
		},
		{
			desc: "Configurations applied",
			record: func(tracker *Tracker) {
				tracker.ConfigurationReceived("internal", true)
				tracker.ConfigurationReceived("kubernetescrd", true)
				tracker.ConfigurationApplied([]string{"internal", "kubernetescrd"})
			},
			expectedReady: true,
		},
		{
			desc: "Empty configuration not applied",
			record: func(tracker *Tracker) {
				tracker.ConfigurationReceived("internal", true)
				tracker.ConfigurationApplied([]string{"internal"})
				tracker.ConfigurationReceived("kubernetescrd", false)
			},
			expectedReady: true,
		},
		{
			desc: "Configuration applied before being received",
			record: func(tracker *Tracker) {
				tracker.ConfigurationReceived("internal", true)
				tracker.ConfigurationApplied([]string{"internal", "kubernetescrd"})
				tracker.ConfigurationReceived("kubernetescrd", true)
			},
			expectedNotApplied: []string{"kubernetescrd"},
		},
		{
			desc: "Only the first configuration of a provider counts",
			record: func(tracker *Tracker) {
				tracker.ConfigurationReceived("internal", true)
				tracker.ConfigurationApplied([]string{"internal"})
				tracker.ConfigurationReceived("kubernetescrd", true)
				tracker.ConfigurationReceived("kubernetescrd", false)
			},
			expectedNotApplied: []string{"kubernetescrd"},
		},
		{
			desc: "Unknown providers ignored",
			record: func(tracker *Tracker) {
				tracker.ConfigurationReceived("internal", true)
				tracker.ConfigurationReceived("rest", true)
				tracker.ConfigurationApplied([]string{"internal", "rest"})
			},
			expectedNotReceived: []string{"kubernetescrd"},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			tracker := NewTracker([]string{"internal", "kubernetescrd"})

			test.record(tracker)

			assert.Equal(t, test.expectedReady, tracker.Ready())

			notReceived, notApplied := tracker.Pending()
			assert.Equal(t, test.expectedNotReceived, notReceived)
			assert.Equal(t, test.expectedNotApplied, notApplied)
		})
	}
}

func TestTrackerWithoutProviders(t *testing.T) {
	tracker := NewTracker(nil)

	tracker.ConfigurationReceived("internal", false)
	tracker.ConfigurationApplied([]string{"internal"})

	assert.False(t, tracker.Ready())
}
