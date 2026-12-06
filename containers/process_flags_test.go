// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package containers

import (
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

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
	assert.False(t, p.flagsSettled, "a young process is read again next time")
}

func TestProcessFlagsSettle(t *testing.T) {
	cmd := startWithEnv(t, "CODEXRAY_EBPF_L7=disabled")
	p := &Process{Pid: uint32(cmd.Process.Pid), StartedAt: time.Now().Add(-time.Minute)}

	assert.True(t, p.flags().EbpfL7Disabled)
	assert.True(t, p.flagsSettled)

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
	p.Flags.EbpfL7Disabled = true
	assert.True(t, p.flags().EbpfL7Disabled)
}
