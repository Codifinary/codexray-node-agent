// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package prom

import (
	"testing"

	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/assert"
)

func series(name, containerId string) prompb.TimeSeries {
	labels := []prompb.Label{{Name: "__name__", Value: name}}
	if containerId != "" {
		labels = append(labels, prompb.Label{Name: "container_id", Value: containerId})
	}
	return prompb.TimeSeries{Labels: labels}
}

func names(wr *prompb.WriteRequest) []string {
	var res []string
	for _, ts := range wr.Timeseries {
		res = append(res, ts.Labels[0].Value+"@"+containerIdOf(&ts))
	}
	return res
}

func TestCapContainerSeries(t *testing.T) {
	build := func() *prompb.WriteRequest {
		return &prompb.WriteRequest{Timeseries: []prompb.TimeSeries{
			series("node_cpu", ""),
			series("c1", "/k8s/b/pod/c"), series("c2", "/k8s/b/pod/c"),
			series("c1", "/k8s/a/pod/c"), series("c2", "/k8s/a/pod/c"),
			series("node_mem", ""),
			series("c1", "/k8s/c/pod/c"),
		}}
	}

	// Under the cap or disabled: nothing dropped.
	for _, max := range []int{0, -1, 7, 100} {
		wr := build()
		dropped, containers := capContainerSeries(wr, max)
		assert.Equal(t, 0, dropped, "max=%d", max)
		assert.Equal(t, 0, containers, "max=%d", max)
		assert.Len(t, wr.Timeseries, 7)
	}

	// Budget 6 - 2 node series = 4: a (2) and b (2) fit in id order, c does not.
	wr := build()
	dropped, containers := capContainerSeries(wr, 6)
	assert.Equal(t, 1, dropped)
	assert.Equal(t, 1, containers)
	assert.Equal(t, []string{"node_cpu@", "c1@/k8s/b/pod/c", "c2@/k8s/b/pod/c", "c1@/k8s/a/pod/c", "c2@/k8s/a/pod/c", "node_mem@"}, names(wr))

	// Budget 3: a fits; b (2) does not and c may not jump ahead of it.
	wr = build()
	dropped, containers = capContainerSeries(wr, 5)
	assert.Equal(t, 3, dropped)
	assert.Equal(t, 2, containers)
	assert.Equal(t, []string{"node_cpu@", "c1@/k8s/a/pod/c", "c2@/k8s/a/pod/c", "node_mem@"}, names(wr))

	// A cap below the node series keeps every node series and no container.
	wr = build()
	dropped, _ = capContainerSeries(wr, 1)
	assert.Equal(t, 5, dropped)
	assert.Equal(t, []string{"node_cpu@", "node_mem@"}, names(wr))
}
