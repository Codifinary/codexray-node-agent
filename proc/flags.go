// Copyright Codexray
// Derived from coroot/coroot-node-agent (https://github.com/coroot/coroot-node-agent).
// SPDX-License-Identifier: Apache-2.0

package proc

import (
	"bufio"
	"os"
	"strings"
)

type Flags struct {
	EbpfProfilingDisabled bool
	EbpfTracesDisabled    bool
	// EbpfL7Disabled (CODEXRAY_EBPF_L7=disabled) turns off eBPF L7 metrics and traces
	// for the process's container, for apps that report through OpenTelemetry.
	EbpfL7Disabled        bool
	LogMonitoringDisabled bool
}

func GetFlags(pid uint32) (Flags, error) {
	flags := Flags{}
	f, err := os.Open(Path(pid, "environ"))
	if err != nil {
		return Flags{}, err
	}
	defer f.Close()
	reader := bufio.NewReader(f)
	for {
		line, err := reader.ReadString(0)
		if err != nil {
			break
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		if !strings.HasPrefix(kv[0], "CODEXRAY_") {
			continue
		}
		switch kv[0] {
		case "CODEXRAY_EBPF_PROFILING":
			flags.EbpfProfilingDisabled = strings.Contains(kv[1], "disabled")
		case "CODEXRAY_LOG_MONITORING":
			flags.LogMonitoringDisabled = strings.Contains(kv[1], "disabled")
		case "CODEXRAY_EBPF_TRACES":
			flags.EbpfTracesDisabled = strings.Contains(kv[1], "disabled")
		case "CODEXRAY_EBPF_L7":
			flags.EbpfL7Disabled = strings.Contains(kv[1], "disabled")
		}
	}
	return flags, nil
}
