// Copyright Codexray
// Derived from coroot/coroot-node-agent (https://github.com/coroot/coroot-node-agent).
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/codifinary/codexray-node-agent/flags"
	"k8s.io/klog/v2"
)

type containerFilter struct {
	allowList []*regexp.Regexp
	denyList  []*regexp.Regexp
	// nodeOnly: no container is monitored. Set when the allowlist is missing, has an
	// invalid pattern or has a pattern that would admit unlisted workloads.
	nodeOnly bool
}

var ContainerFilter *containerFilter

// NodeOnlyReason says why the agent runs in node-only mode; empty when it does not.
var NodeOnlyReason string

// l7DisabledContainers are the --l7-disabled-containers patterns.
var l7DisabledContainers []*regexp.Regexp

// L7DisabledByConfig reports whether --l7-disabled-containers turns off eBPF L7 for the container.
func L7DisabledByConfig(containerId string) bool {
	for _, r := range l7DisabledContainers {
		if r.MatchString(containerId) {
			return true
		}
	}
	return false
}

func init() {
	for _, v := range *flags.L7DisabledContainers {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		r, err := regexp.Compile(v)
		if err != nil {
			klog.Errorf("ignoring invalid --l7-disabled-containers pattern %q: %s", v, err)
			continue
		}
		l7DisabledContainers = append(l7DisabledContainers, r)
	}
	if len(l7DisabledContainers) > 0 {
		klog.Infoln("eBPF L7 disabled for containers matching:", *flags.L7DisabledContainers)
	}

	allowList := *flags.ContainerAllowlist
	if strings.HasSuffix(os.Args[0], ".test") && len(allowList) == 0 {
		// Unit tests construct containers without configuring an allowlist.
		f, err := newContainerFilter(nil, *flags.ContainerDenylist)
		if err != nil {
			klog.Exitf("invalid container filter: %s", err)
		}
		ContainerFilter = f
		return
	}
	patterns, reason := resolveContainerAllowlist(allowList)
	f, err := newContainerFilter(patterns, *flags.ContainerDenylist)
	if err != nil {
		// Only the denylist can fail here: allowlist patterns were compiled above.
		klog.Errorf("invalid container denylist, running in node-only mode: %s", err)
		f, reason = &containerFilter{}, "invalid --container-denylist: "+err.Error()
	}
	if reason != "" {
		f.nodeOnly = true
		NodeOnlyReason = reason
		klog.Warningf("NODE-ONLY MODE: %s. Node metrics are sent; no container metrics, logs, traces or profiles. "+
			"Set --container-allowlist (CONTAINER_ALLOWLIST) to the workloads to monitor, e.g. ^/k8s/(prod|payments)/", reason)
	}
	ContainerFilter = f
}

// catchAllProbes are container IDs no real workload has. An allowlist pattern that
// matches one of them would also match workloads nobody listed, so it is treated as
// a catch-all. This judges what a pattern matches, not how it is written.
var catchAllProbes = []string{
	"/k8s/zz-probe-ns-8f3a/zz-probe-pod-8f3a/zz-probe",
	"/k8s-cronjob/zz-probe-ns-8f3a/zz-probe-job/zz-probe",
	"/system.slice/zz-probe-8f3a.service",
	"/docker/zz-probe-8f3a",
}

// resolveContainerAllowlist returns the trimmed allowlist patterns, or a non-empty
// reason for node-only mode: no patterns, an invalid pattern or a catch-all pattern.
// It never fails the agent: an earlier release exited here and took monitoring down.
func resolveContainerAllowlist(allowList []string) ([]string, string) {
	res := make([]string, 0, len(allowList))
	for _, v := range allowList {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		r, err := regexp.Compile(v)
		if err != nil {
			klog.Errorf("invalid container allowlist pattern %q: %s", v, err)
			return nil, fmt.Sprintf("allowlist pattern %q is not a valid regex", v)
		}
		for _, probe := range catchAllProbes {
			if r.MatchString(probe) {
				klog.Errorf("container allowlist pattern %q matches every container like %s; list the workloads instead", v, probe)
				return nil, fmt.Sprintf("allowlist pattern %q matches unlisted workloads (%s)", v, probe)
			}
		}
		res = append(res, v)
	}
	if len(res) == 0 {
		return nil, "no --container-allowlist (CONTAINER_ALLOWLIST) is set"
	}
	return res, ""
}

// NodeOnly reports whether the agent monitors no containers at all.
func (f *containerFilter) NodeOnly() bool {
	return f.nodeOnly
}

func newContainerFilter(allowList, denyList []string) (*containerFilter, error) {
	f := &containerFilter{}
	klog.Infoln("container allowlist:", allowList)
	klog.Infoln("container denylist:", denyList)
	for _, v := range allowList {
		r, err := regexp.Compile(v)
		if err != nil {
			return nil, err
		}
		f.allowList = append(f.allowList, r)
	}
	for _, v := range denyList {
		r, err := regexp.Compile(v)
		if err != nil {
			return nil, err
		}
		f.denyList = append(f.denyList, r)
	}
	return f, nil
}

func (f *containerFilter) ShouldBeSkipped(containerId string) bool {
	if f.nodeOnly {
		return true
	}
	if f.skippedByDenylist(containerId) {
		return true
	}
	return f.skippedByAllowlist(containerId)
}

func (f *containerFilter) skippedByAllowlist(containerId string) bool {
	if len(f.allowList) == 0 {
		return false
	}
	for _, v := range f.allowList {
		if v.MatchString(containerId) {
			return false
		}
	}
	return true
}

func (f *containerFilter) skippedByDenylist(containerId string) bool {
	if len(f.denyList) == 0 {
		return false
	}
	for _, v := range f.denyList {
		if v.MatchString(containerId) {
			return true
		}
	}
	return false
}
