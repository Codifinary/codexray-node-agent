// Copyright Codexray
// Derived from coroot/coroot-node-agent (https://github.com/coroot/coroot-node-agent).
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The container env keys the agent reads the OpenTelemetry service identity from.
const (
	OtelServiceNameEnv        = "OTEL_SERVICE_NAME"
	OtelResourceAttributesEnv = "OTEL_RESOURCE_ATTRIBUTES"
)

var (
	deploymentPodRegex  = regexp.MustCompile(`(/k8s/[a-z0-9-]+/[a-z0-9-]+)-[0-9a-f]{1,10}-[bcdfghjklmnpqrstvwxz2456789]{5}/.+`)
	daemonsetPodRegex   = regexp.MustCompile(`(/k8s/[a-z0-9-]+/[a-z0-9-]+)-[bcdfghjklmnpqrstvwxz2456789]{5}/.+`)
	statefulsetPodRegex = regexp.MustCompile(`(/k8s/[a-z0-9-]+/[a-z0-9-]+)-\d+/.+`)
	cronjobPodRegex     = regexp.MustCompile(`(/k8s-cronjob/[a-z0-9-]+/[a-z0-9-]+)/.+`)
)

func ContainerIdToOtelServiceName(containerId string) string {
	if !strings.HasPrefix(containerId, "/k8s/") {
		return containerId
	}
	for _, r := range []*regexp.Regexp{deploymentPodRegex, daemonsetPodRegex, statefulsetPodRegex, cronjobPodRegex} {
		if g := r.FindStringSubmatch(containerId); len(g) == 2 {
			return g[1]
		}
	}
	return containerId
}

// otelLabelValueMaxLen caps the bytes of a service name or version: both come from a
// workload's env and are exported as labels on every scrape.
const otelLabelValueMaxLen = 128

// otelLabelValue makes a service name or version from a workload's env safe as a metric label:
// valid UTF-8 (a label value that isn't makes the scrape panic), without control characters,
// trimmed and at most otelLabelValueMaxLen bytes.
func otelLabelValue(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(v, ""))
	v = strings.TrimSpace(v)
	if len(v) <= otelLabelValueMaxLen {
		return v
	}
	cut := otelLabelValueMaxLen
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return strings.TrimSpace(v[:cut])
}

// OtelServiceFromEnv is the service name and version an OpenTelemetry SDK would report from
// this env: OTEL_SERVICE_NAME, else service.name of OTEL_RESOURCE_ATTRIBUTES, and its
// service.version. Malformed attribute pairs are skipped. Both are safe as label values:
// see otelLabelValue.
func OtelServiceFromEnv(env map[string]string) (name, version string) {
	for _, pair := range strings.Split(env[OtelResourceAttributesEnv], ",") {
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		if decoded, err := url.PathUnescape(strings.TrimSpace(value)); err == nil {
			value = decoded
		}
		switch strings.TrimSpace(key) {
		case "service.name":
			name = otelLabelValue(value)
		case "service.version":
			version = otelLabelValue(value)
		}
	}
	if serviceName := otelLabelValue(env[OtelServiceNameEnv]); serviceName != "" {
		name = serviceName
	}
	return name, version
}
