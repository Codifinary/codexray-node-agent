package containers

import (
	"testing"
	"time"

	"github.com/codifinary/codexray-node-agent/cgroup"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCountersStartIsTheFirstProcessStartAndNeverMovesLater(t *testing.T) {
	started := time.Date(2026, 12, 11, 15, 8, 0, 0, time.UTC)
	c := &Container{cgroup: &cgroup.Cgroup{Id: "/kubepods/pod1/abc"}}
	assert.True(t, c.countersStartLocked().IsZero(), "unknown until a process start is seen")
	c.firstStartedAt = started
	assert.Equal(t, started, c.countersStartLocked())
	c.firstStartedAt = started.Add(time.Hour)
	assert.Equal(t, started, c.countersStartLocked(), "a later start would read as a counter reset")
}

func TestCounterSinceCarriesTheCreatedTimestamp(t *testing.T) {
	started := time.Date(2026, 12, 11, 15, 8, 0, 0, time.UTC)
	desc := prometheus.NewDesc("container_resources_cpu_usage_seconds_total", "", []string{"kind"}, nil)
	var m dto.Metric
	require.NoError(t, counterSince(desc, 24.8, started, "some").Write(&m))
	assert.Equal(t, started, m.GetCounter().GetCreatedTimestamp().AsTime())
	assert.Equal(t, 24.8, m.GetCounter().GetValue())

	m.Reset()
	require.NoError(t, counterSince(desc, 24.8, time.Time{}, "some").Write(&m))
	assert.Nil(t, m.GetCounter().GetCreatedTimestamp(), "an unknown start sends a plain counter")
}
