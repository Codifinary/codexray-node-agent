package prom

import (
	"testing"

	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/proto"
)

func TestLocalOnly(t *testing.T) {
	for name, want := range map[string]bool{
		"node_agent_info":                               false,
		"node_agent_uptime_seconds":                     false,
		"node_agent_dogstatsd_parsed_total":             true,
		"node_agent_profiling_collect_duration_seconds": true,
		"node_agent_cgroup_memory_stat_bytes":           true,
		"node_agent_info_extra":                         true, // exact names only
		"go_goroutines":                                 true,
		"process_resident_memory_bytes":                 true,
		"promhttp_metric_handler_requests_total":        true,
		"node_cpu_usage_seconds_total":                  false,
		"container_net_tcp_active_connections":          false,
	} {
		if got := localOnly(name); got != want {
			t.Errorf("localOnly(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestBuildWriteRequestSendsOnlyReadSelfMetrics(t *testing.T) {
	gauge := func(name string) *dto.MetricFamily {
		return &dto.MetricFamily{Name: proto.String(name), Type: dto.MetricType_GAUGE.Enum(),
			Metric: []*dto.Metric{{Gauge: &dto.Gauge{Value: proto.Float64(1)}}}}
	}
	wr := buildWriteRequest([]*dto.MetricFamily{
		gauge("node_agent_info"), gauge("node_agent_uptime_seconds"), gauge("node_agent_feature_enabled"),
		gauge("node_agent_dogstatsd_active_series"), gauge("node_resources_cpu_usage_seconds_total"),
	}, 1, nil)
	got := map[string]bool{}
	for _, ts := range wr.Timeseries {
		for _, l := range ts.Labels {
			if l.Name == "__name__" {
				got[l.Value] = true
			}
		}
	}
	want := map[string]bool{"node_agent_info": true, "node_agent_uptime_seconds": true, "node_resources_cpu_usage_seconds_total": true}
	if len(got) != len(want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
	for n := range want {
		if !got[n] {
			t.Errorf("%s not sent; sent %v", n, got)
		}
	}
}
