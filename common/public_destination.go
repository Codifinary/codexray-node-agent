// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"strings"

	"inet.af/netaddr"
)

// Values of --public-destination-mode.
const (
	PublicDestinationIP        = "ip"
	PublicDestinationFQDN      = "fqdn"
	PublicDestinationAggregate = "aggregate"
)

// PublicDestinationAggregateIP is the host used for the merged series of all public
// destinations on one port. The backend parses "<ip>:<port>", sees no actual destination,
// and falls back to the port based external service name (443 -> http, 5432 -> postgres...).
var PublicDestinationAggregateIP = netaddr.IPv4(0, 0, 0, 0)

var (
	// PublicDestinationMode controls how public destinations are labeled on per-destination
	// metrics. The zero value behaves as "ip": labels are unchanged.
	PublicDestinationMode = PublicDestinationIP
	// publicDestinationExempt are the explicitly whitelisted public prefixes (catch-all
	// prefixes such as the 0.0.0.0/0 default are not explicit) that keep their IP labels.
	publicDestinationExempt []netaddr.IPPrefix
)

// SetPublicDestinationExempt records the explicit --track-public-network prefixes. Catch-all
// prefixes (/0) are ignored: they mean "track everything", not "keep every IP".
func SetPublicDestinationExempt(prefixes []netaddr.IPPrefix) {
	var exempt []netaddr.IPPrefix
	for _, p := range prefixes {
		if p.Bits() > 0 {
			exempt = append(exempt, p)
		}
	}
	publicDestinationExempt = exempt
}

// IsMerged reports whether ForMetrics replaces the destination of dk by an FQDN or an
// aggregate token, so that the real IP has no series of its own.
func (dk DestinationKey) IsMerged() bool {
	return dk.mapPublic(PublicDestinationMode, publicDestinationExempt).destination != dk.destination
}

// FQDNHint returns the FQDN the container resolved for the destination (mode fqdn only).
func (dk DestinationKey) FQDNHint() string { return dk.fqdn }

// WithoutFQDNHint returns dk without the FQDN hint, so that mode fqdn falls back to the
// aggregate token.
func (dk DestinationKey) WithoutFQDNHint() DestinationKey {
	dk.fqdn = ""
	return dk
}

// IsValidHostname reports whether s can be used as a metric label hostname: 1..253 chars
// of [A-Za-z0-9._-]. Anything else (non UTF-8 bytes, ':' that would break "host:port")
// is rejected.
func IsValidHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

var (
	benchmarkNet = netaddr.MustParseIPPrefix("198.18.0.0/15") // RFC 2544 benchmarking, used as internal address space by some clouds
	thisNet      = netaddr.MustParseIPPrefix("0.0.0.0/8")     // "this network", also the aggregate token
)

func isPublicNonExempt(ip netaddr.IP, exempt []netaddr.IPPrefix) bool {
	if ip.IsZero() || ip.IsUnspecified() || !IsIpExternal(ip) {
		return false
	}
	if ip.Is4() && (benchmarkNet.Contains(ip) || thisNet.Contains(ip)) {
		return false
	}
	for _, p := range exempt {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// mapPublic replaces a public, non-whitelisted destination with the FQDN the container
// resolved for it (mode fqdn, when known) or with an aggregate token per port. Private,
// loopback and explicitly whitelisted destinations, and destinations that are already an
// FQDN, are returned unchanged.
func (dk DestinationKey) mapPublic(mode string, exempt []netaddr.IPPrefix) DestinationKey {
	if mode != PublicDestinationFQDN && mode != PublicDestinationAggregate {
		return dk
	}
	dst := dk.destination
	if dst.IP().IsZero() || !isPublicNonExempt(dst.IP(), exempt) {
		return dk
	}
	// The connection is public when the real backend is too; a public address that is
	// NATed to a private one (hairpin) stays as it is.
	if act := dk.actualDestination; act.Port() != 0 && !isPublicNonExempt(act.IP(), exempt) {
		return dk
	}
	if mode == PublicDestinationFQDN && dk.fqdn != "" {
		return DestinationKey{destination: HostPortWithEmptyIP(strings.ToLower(dk.fqdn), dst.Port())}
	}
	return DestinationKey{destination: HostPortFromIPPort(netaddr.IPPortFrom(PublicDestinationAggregateIP, dst.Port()))}
}
