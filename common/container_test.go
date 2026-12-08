// Copyright Codexray
// Derived from coroot/coroot-node-agent (https://github.com/coroot/coroot-node-agent).
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContainerFilter(t *testing.T) {
	f, err := newContainerFilter(nil, nil)
	require.NoError(t, err)

	assert.False(t, f.ShouldBeSkipped("/k8s/default/pod/container"))

	f, err = newContainerFilter([]string{`.+/default/.+`}, nil)
	require.NoError(t, err)
	assert.False(t, f.ShouldBeSkipped("/k8s/default/pod/container"))
	assert.True(t, f.ShouldBeSkipped("/k8s/default1/pod/container"))

	f, err = newContainerFilter(nil, []string{`.+/jobs/.+`})
	require.NoError(t, err)
	assert.False(t, f.ShouldBeSkipped("/k8s/default/pod/container"))
	assert.True(t, f.ShouldBeSkipped("/k8s/jobs/pod/container"))

	f, err = newContainerFilter([]string{`.+`}, []string{`.+/jobs/.+`})
	require.NoError(t, err)
	assert.False(t, f.ShouldBeSkipped("/k8s/default/pod/container"))
	assert.True(t, f.ShouldBeSkipped("/k8s/jobs/pod/container"))
}

func TestResolveContainerAllowlistNodeOnly(t *testing.T) {
	for _, allowList := range [][]string{
		// missing or empty
		nil,
		{},
		{""},
		{"   "},
		// invalid regex
		{"*"},
		{" * "},
		{"**"},
		{`^/k8s/default/.+`, "*"},
		{`^/k8s/(prod`},
		// catch-all: judged by what the pattern matches, not how it is written
		{".*"},
		{".+"},
		{"^/"},
		{"/"},
		{"^/k8s/"},
		{"^/k8s/.*"},
		{`^/k8s(-cronjob)?/.*`},
		{"^/k8s-cronjob/"},
		{`^/k8s/[a-z0-9-]+/`},
		{`^/system\.slice/.*`},
		{"^/docker/"},
		{"zz-probe"},
		// one catch-all spoils an otherwise valid list
		{`^/k8s/prod/`, ".*"},
		// the preprod canary's list: both patterns are catch-alls
		{`^/k8s/.*`, `^/system\.slice/.*`},
		{`^/k8s/.*`, `^/system\.slice/(kubelet|containerd)\.service$`},
	} {
		res, reason := resolveContainerAllowlist(allowList)
		assert.NotEmpty(t, reason, "allowlist %q", allowList)
		assert.Nil(t, res, "allowlist %q", allowList)
	}
}

func TestResolveContainerAllowlistNamedWorkloads(t *testing.T) {
	res, reason := resolveContainerAllowlist([]string{
		` ^/k8s/default/.+ `, `^/system\.slice/nginx\.service$`, `^/k8s/(prod|payments)/`, "", `^/k8s-cronjob/billing/`,
	})
	assert.Empty(t, reason)
	assert.Equal(t, []string{`^/k8s/default/.+`, `^/system\.slice/nginx\.service$`, `^/k8s/(prod|payments)/`, `^/k8s-cronjob/billing/`}, res)
}

func TestNodeOnlyFilterSkipsEverything(t *testing.T) {
	f, err := newContainerFilter(nil, nil)
	require.NoError(t, err)
	f.nodeOnly = true
	assert.True(t, f.NodeOnly())
	assert.True(t, f.ShouldBeSkipped("/k8s/default/pod/container"))
	assert.True(t, f.ShouldBeSkipped("/system.slice/nginx.service"))
}
