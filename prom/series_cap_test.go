// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package prom

import (
	"testing"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
)

func series(name, containerId string) prompb.TimeSeries {
	labels := []prompb.Label{{Name: "__name__", Value: name}}
	if containerId != "" {
		labels = append(labels, prompb.Label{Name: "container_id", Value: containerId})
	}
	return prompb.TimeSeries{Labels: labels}
}

func containers(wr *prompb.WriteRequest) []string {
	var res []string
	seen := map[string]bool{}
	for _, ts := range wr.Timeseries {
		id := containerIdOf(&ts)
		if !seen[id] {
			seen[id] = true
			res = append(res, id)
		}
	}
	return res
}

// request builds a write request with 2 node series and n series per container.
func request(perContainer map[string]int) *prompb.WriteRequest {
	wr := &prompb.WriteRequest{Timeseries: []prompb.TimeSeries{series("node_cpu", ""), series("node_mem", "")}}
	for id, n := range perContainer {
		for i := 0; i < n; i++ {
			wr.Timeseries = append(wr.Timeseries, series("container_x", id))
		}
	}
	return wr
}

func TestSeriesCapUnderLimitOrDisabled(t *testing.T) {
	for _, max := range []int{0, -1, 7, 100} {
		c := newSeriesCap()
		wr := request(map[string]int{"/k8s/a/p/c": 2, "/k8s/b/p/c": 3})
		dropped, n := c.apply(wr, max)
		assert.Equal(t, 0, dropped, "max=%d", max)
		assert.Equal(t, 0, n, "max=%d", max)
		assert.Len(t, wr.Timeseries, 7)
	}
}

func TestSeriesCapSkipsWhatDoesNotFit(t *testing.T) {
	// First seen together: container_id order. Budget 8 - 2 node series = 6:
	// a (2) fits, b (10) is skipped, c (3) still fits after it.
	c := newSeriesCap()
	wr := request(map[string]int{"/k8s/a/p/c": 2, "/k8s/b/p/c": 10, "/k8s/c/p/c": 3})
	dropped, n := c.apply(wr, 8)
	assert.Equal(t, 10, dropped)
	assert.Equal(t, 1, n)
	assert.ElementsMatch(t, []string{"", "/k8s/a/p/c", "/k8s/c/p/c"}, containers(wr))
}

func TestSeriesCapKeepsOldestContainers(t *testing.T) {
	c := newSeriesCap()
	// Scrape 1: the established app, sorted last by ID.
	c.apply(request(map[string]int{"/k8s/zz-app/p/c": 4}), 100)
	// Scrape 2: a burst of new containers that sort before it. Budget 8 - 2 = 6.
	wr := request(map[string]int{"/k8s/zz-app/p/c": 4, "/k8s/aa-new/p1/c": 2, "/k8s/aa-new/p2/c": 2})
	dropped, n := c.apply(wr, 8)
	assert.Equal(t, 2, dropped)
	assert.Equal(t, 1, n)
	assert.ElementsMatch(t, []string{"", "/k8s/zz-app/p/c", "/k8s/aa-new/p1/c"}, containers(wr))
}

func TestSeriesCapForgetsGoneContainers(t *testing.T) {
	c := newSeriesCap()
	c.apply(request(map[string]int{"/k8s/a/p/c": 1}), 100)
	c.apply(request(map[string]int{"/k8s/b/p/c": 1}), 100)
	assert.Len(t, c.firstSeen, 1)
	// a comes back: it is now newer than b.
	c.apply(request(map[string]int{"/k8s/a/p/c": 1, "/k8s/b/p/c": 1}), 100)
	assert.Less(t, c.firstSeen["/k8s/b/p/c"], c.firstSeen["/k8s/a/p/c"])
}

func TestSeriesCapBelowNodeSeries(t *testing.T) {
	c := newSeriesCap()
	wr := request(map[string]int{"/k8s/a/p/c": 2, "/k8s/b/p/c": 3})
	dropped, _ := c.apply(wr, 1)
	assert.Equal(t, 5, dropped)
	assert.Equal(t, []string{""}, containers(wr))
	assert.Len(t, wr.Timeseries, 2)
}

func TestRuntimeMetricsStayLocal(t *testing.T) {
	gauge := dto.MetricType_GAUGE
	family := func(name string) *dto.MetricFamily {
		return &dto.MetricFamily{Name: proto.String(name), Type: &gauge,
			Metric: []*dto.Metric{{Gauge: &dto.Gauge{Value: proto.Float64(1)}}}}
	}
	wr := buildWriteRequest([]*dto.MetricFamily{
		family("go_goroutines"), family("process_resident_memory_bytes"), family("promhttp_metric_handler_errors_total"),
		family("node_agent_info"), family("node_load1"), family("container_info"),
	}, 1, nil)
	var names []string
	for _, ts := range wr.Timeseries {
		names = append(names, ts.Labels[0].Value)
	}
	assert.ElementsMatch(t, []string{"node_agent_info", "node_load1", "container_info"}, names)
}
