package prom

import (
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestCountersCarryTheirStartTimeToTheCollector(t *testing.T) {
	started := time.UnixMilli(1797000000000)
	name, kind := "container_resources_cpu_usage_seconds_total", dto.MetricType_COUNTER
	mfs := []*dto.MetricFamily{{Name: &name, Type: &kind, Metric: []*dto.Metric{
		{Counter: &dto.Counter{Value: proto.Float64(24.8), CreatedTimestamp: timestamppb.New(started)}},
		{Label: []*dto.LabelPair{{Name: proto.String("kind"), Value: proto.String("some")}}, Counter: &dto.Counter{Value: proto.Float64(3)}},
	}}}
	wr := buildWriteRequest(mfs, 1797000330000, nil)
	require.Len(t, wr.Timeseries, 2)
	assert.Contains(t, wr.Timeseries[0].Labels, prompb.Label{Name: startTimeLabel, Value: "1797000000000"})
	for _, label := range wr.Timeseries[1].Labels {
		assert.NotEqual(t, startTimeLabel, label.Name, "a counter without a created time sends none")
	}
}
