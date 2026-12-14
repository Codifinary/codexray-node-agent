package containers

import (
	"testing"
	"time"

	"github.com/codifinary/codexray-node-agent/common"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContainerInfoLabels(t *testing.T) {
	m := containerInfoMetric(&ContainerMetadata{image: "registry/shop:1.2.3", runtimeID: "4d1f9c", imageID: "sha256:ab12",
		otelServiceName: "shop", otelServiceVersion: "1.2.3"})
	var out dto.Metric
	require.NoError(t, m.Write(&out))
	labels := map[string]string{}
	for _, l := range out.GetLabel() {
		labels[l.GetName()] = l.GetValue()
	}
	assert.Equal(t, map[string]string{
		"image": "registry/shop:1.2.3", "systemd_triggered_by": "", "container_runtime_id": "4d1f9c",
		"image_id": "sha256:ab12", "otel_service_name": "shop", "otel_service_version": "1.2.3",
	}, labels)
}

func TestContainerInfoSurvivesAnUndecodableOtelVersion(t *testing.T) {
	name, version := common.OtelServiceFromEnv(map[string]string{
		common.OtelResourceAttributesEnv: "service.name=shop%fe,service.version=%ff"})
	md := &ContainerMetadata{otelServiceName: name, otelServiceVersion: version}
	var out dto.Metric
	require.NotPanics(t, func() { require.NoError(t, containerInfoMetric(md).Write(&out)) },
		"a pod's env must not crash the agent's scrape")
}

func TestContainerInfoStopsWithTheLastProcess(t *testing.T) {
	boot := time.Unix(1_700_000_000, 0)
	stubProcesses(t, map[uint32]time.Time{10: boot, 11: boot.Add(time.Minute)}, nil)
	c := newTestContainer()
	c.metadata = &ContainerMetadata{image: "registry/shop:1.2.3"}
	require.NotNil(t, c.onProcessStart(10))
	assert.True(t, c.reportsInfoLocked())

	c.onProcessExit(10, false)
	assert.False(t, c.reportsInfoLocked(), "an exited container must not read as running until gc")

	require.NotNil(t, c.onProcessStart(11))
	assert.True(t, c.reportsInfoLocked(), "a process in the container again")
}

func TestACrashLoopingContainerKeepsItsAge(t *testing.T) {
	boot := time.Unix(1_700_000_000, 0)
	stubProcesses(t, map[uint32]time.Time{10: boot, 11: boot.Add(time.Minute)}, nil)
	c := newTestContainer()
	require.NotNil(t, c.onProcessStart(10))
	assert.True(t, c.youngerThanLocked(30*time.Second, boot.Add(10*time.Second)))

	c.onProcessExit(10, true)
	require.NotNil(t, c.onProcessStart(11))
	assert.Equal(t, 1, c.restarts)
	assert.False(t, c.youngerThanLocked(30*time.Second, boot.Add(time.Minute+5*time.Second)),
		"a restart must not hide the container's metrics for another min-age")
	assert.False(t, c.youngerThanLocked(0, boot), "0 disables the check")
}
