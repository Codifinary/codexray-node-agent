// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package containers

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/codifinary/codexray-node-agent/proc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startWithEnv runs a sleeping child whose environment carries env.
func startWithEnv(t *testing.T, env ...string) *exec.Cmd {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc/<pid>/environ")
	}
	cmd := exec.Command("sleep", "30")
	cmd.Env = append(os.Environ(), env...)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	// Start returns once exec has released the parent, but the kernel sets the new
	// environment's bounds a moment later; until then /proc/<pid>/environ reads empty.
	environ := fmt.Sprintf("/proc/%d/environ", cmd.Process.Pid)
	require.Eventually(t, func() bool {
		b, err := os.ReadFile(environ)
		return err == nil && len(b) > 0
	}, 2*time.Second, time.Millisecond, "child environment never became readable")
	return cmd
}

// A container's first process is registered at fork, before exec gives it the
// container's environment: the flags read then are the runtime's.
func TestProcessFlagsRereadAfterExec(t *testing.T) {
	cmd := startWithEnv(t, "CODEXRAY_EBPF_L7=disabled", "CODEXRAY_EBPF_TRACES=disabled")
	p := &Process{Pid: uint32(cmd.Process.Pid), StartedAt: time.Now()} // flags as read at fork: none

	f := p.flags()
	assert.True(t, f.EbpfL7Disabled)
	assert.True(t, f.EbpfTracesDisabled)
	assert.False(t, p.envSettled, "a young process is read again later")
}

func TestProcessFlagsSettle(t *testing.T) {
	cmd := startWithEnv(t, "CODEXRAY_EBPF_L7=disabled")
	p := &Process{Pid: uint32(cmd.Process.Pid), StartedAt: time.Now().Add(-time.Minute)}

	assert.True(t, p.flags().EbpfL7Disabled)
	assert.True(t, p.envSettled)

	// Settled: the environment is not read again, so a gone process keeps its flags.
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	assert.True(t, p.flags().EbpfL7Disabled)
}

func TestProcessFlagsUnreadableKeepsLast(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc/<pid>/environ")
	}
	p := &Process{Pid: 1 << 30, StartedAt: time.Now()} // no such pid
	p.env.EbpfL7Disabled = true
	assert.True(t, p.flags().EbpfL7Disabled)
}

func TestProcessFlagsRereadRateLimited(t *testing.T) {
	with := startWithEnv(t, "CODEXRAY_EBPF_L7=disabled")
	without := startWithEnv(t)
	p := &Process{Pid: uint32(with.Process.Pid), StartedAt: time.Now()}
	assert.True(t, p.flags().EbpfL7Disabled)

	// Within flagsRereadInterval the environment is not read again
	// (flags runs per L7 event): pointing at another process changes nothing yet.
	p.Pid = uint32(without.Process.Pid)
	assert.True(t, p.flags().EbpfL7Disabled)

	p.envReadAt = time.Now().Add(-flagsRereadInterval)
	assert.False(t, p.flags().EbpfL7Disabled)
}

func TestContainerProcessFlagsAnyProcess(t *testing.T) {
	settled := func(f proc.Flags) *Process { return &Process{env: f, envSettled: true} }
	c := &Container{processes: map[uint32]*Process{
		1: settled(proc.Flags{}),
		2: settled(proc.Flags{EbpfL7Disabled: true}),
		3: settled(proc.Flags{LogMonitoringDisabled: true}),
	}}
	f := c.processFlags()
	assert.True(t, f.EbpfL7Disabled)
	assert.True(t, f.LogMonitoringDisabled)
	assert.False(t, f.EbpfTracesDisabled)
	assert.True(t, c.l7Disabled(f))

	c = &Container{processes: map[uint32]*Process{1: settled(proc.Flags{})}}
	assert.False(t, c.l7Disabled(c.processFlags()))
	c.l7DisabledByConfig = true
	assert.True(t, c.l7Disabled(c.processFlags()), "--l7-disabled-containers alone switches it off")
}
