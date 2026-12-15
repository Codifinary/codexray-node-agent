// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package common

import (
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
	publicDestinationExempt = publicDestinationExempt[:0]
	for _, p := range prefixes {
		if p.Bits() > 0 {
			publicDestinationExempt = append(publicDestinationExempt, p)
		}
	}
}

// IsPublicDestinationAggregated reports whether, in the current mode, per-destination
// series for ip are replaced by an FQDN or an aggregate (so ip has no series of its own).
func IsPublicDestinationAggregated(ip netaddr.IP) bool {
	return PublicDestinationMode != PublicDestinationIP && isPublicNonExempt(ip, publicDestinationExempt)
}

func isPublicNonExempt(ip netaddr.IP, exempt []netaddr.IPPrefix) bool {
	if ip.IsZero() || !IsIpExternal(ip) {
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
		return DestinationKey{destination: HostPortWithEmptyIP(dk.fqdn, dst.Port())}
	}
	return DestinationKey{destination: HostPortFromIPPort(netaddr.IPPortFrom(PublicDestinationAggregateIP, dst.Port()))}
}
