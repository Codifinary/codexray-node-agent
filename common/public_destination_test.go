// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"inet.af/netaddr"
)

func TestMapPublic(t *testing.T) {
	exempt := []netaddr.IPPrefix{netaddr.MustParseIPPrefix("52.1.2.0/24")}
	dk := func(dst, actual string, fqdn string) DestinationKey {
		k := DestinationKey{destination: HostPortFromIPPort(netaddr.MustParseIPPort(dst)), fqdn: fqdn}
		if actual != "" {
			k.actualDestination = HostPortFromIPPort(netaddr.MustParseIPPort(actual))
		}
		return k
	}
	label := func(k DestinationKey) string {
		return k.DestinationLabelValue() + "|" + k.ActualDestinationLabelValue()
	}

	cases := []struct {
		name string
		mode string
		in   DestinationKey
		want string
	}{
		{"ip mode untouched", PublicDestinationIP, dk("3.5.6.7:443", "3.5.6.7:443", ""), "3.5.6.7:443|3.5.6.7:443"},
		{"private untouched (aggregate)", PublicDestinationAggregate, dk("10.43.0.10:80", "10.42.1.5:80", ""), "10.43.0.10:80|10.42.1.5:80"},
		{"carrier-grade NAT range is private", PublicDestinationAggregate, dk("100.64.1.1:80", "100.64.1.1:80", ""), "100.64.1.1:80|100.64.1.1:80"},
		{"loopback untouched", PublicDestinationAggregate, dk("127.0.0.1:80", "127.0.0.1:80", ""), "127.0.0.1:80|127.0.0.1:80"},
		{"whitelisted public untouched", PublicDestinationAggregate, dk("52.1.2.9:443", "52.1.2.9:443", ""), "52.1.2.9:443|52.1.2.9:443"},
		{"public to private hairpin untouched", PublicDestinationAggregate, dk("3.5.6.7:443", "10.42.0.5:8443", ""), "3.5.6.7:443|10.42.0.5:8443"},
		{"aggregate by port", PublicDestinationAggregate, dk("3.5.6.7:443", "3.5.6.7:443", ""), "0.0.0.0:443|"},
		{"aggregate other port", PublicDestinationAggregate, dk("3.5.6.8:5432", "3.5.6.8:5432", ""), "0.0.0.0:5432|"},
		{"aggregate unknown actual", PublicDestinationAggregate, dk("3.5.6.7:443", "", ""), "0.0.0.0:443|"},
		{"aggregate ignores fqdn", PublicDestinationAggregate, dk("3.5.6.7:443", "3.5.6.7:443", "s3.amazonaws.com"), "0.0.0.0:443|"},
		{"aggregate IPv6", PublicDestinationAggregate, dk("[2600:1f18::1]:443", "[2600:1f18::1]:443", ""), "0.0.0.0:443|"},
		{"IPv6 private untouched", PublicDestinationAggregate, dk("[fd00::1]:443", "[fd00::1]:443", ""), "[fd00::1]:443|[fd00::1]:443"},
		{"fqdn known", PublicDestinationFQDN, dk("3.5.6.7:443", "3.5.6.7:443", "s3.amazonaws.com"), "s3.amazonaws.com:443|"},
		{"fqdn unknown falls back to aggregate", PublicDestinationFQDN, dk("3.5.6.7:443", "3.5.6.7:443", ""), "0.0.0.0:443|"},
		{"fqdn IPv6 unknown", PublicDestinationFQDN, dk("[2600:1f18::1]:443", "[2600:1f18::1]:443", ""), "0.0.0.0:443|"},
		{"fqdn whitelisted untouched", PublicDestinationFQDN, dk("52.1.2.9:443", "52.1.2.9:443", "x.example.com"), "52.1.2.9:443|52.1.2.9:443"},
		{"existing fqdn key untouched", PublicDestinationAggregate,
			NewDestinationKey(netaddr.MustParseIPPort("3.5.6.7:443"), netaddr.MustParseIPPort("3.5.6.7:443"),
				&Domain{FQDN: "s3.amazonaws.com", SpecifyIP: false}), "s3.amazonaws.com:443|"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, label(tc.in.mapPublic(tc.mode, exempt)))
		})
	}
}

func TestMapPublicMergesIPs(t *testing.T) {
	a := NewDestinationKey(netaddr.MustParseIPPort("3.5.6.7:443"), netaddr.MustParseIPPort("3.5.6.7:443"), nil)
	b := NewDestinationKey(netaddr.MustParseIPPort("52.9.9.9:443"), netaddr.MustParseIPPort("52.9.9.9:443"), nil)
	assert.NotEqual(t, a, b)
	assert.Equal(t, a.mapPublic(PublicDestinationAggregate, nil), b.mapPublic(PublicDestinationAggregate, nil))
}

func TestForMetricsPublicDestination(t *testing.T) {
	prevMode, prevDrop := PublicDestinationMode, DropActualDestination
	prevExempt := publicDestinationExempt
	defer func() {
		PublicDestinationMode, DropActualDestination, publicDestinationExempt = prevMode, prevDrop, prevExempt
	}()
	DropActualDestination = false

	// The 0.0.0.0/0 default is not an explicit whitelist.
	SetPublicDestinationExempt([]netaddr.IPPrefix{netaddr.MustParseIPPrefix("0.0.0.0/0"), netaddr.MustParseIPPrefix("::/0")})
	assert.Empty(t, publicDestinationExempt)

	ip := netaddr.MustParseIPPort("3.5.6.7:443")
	PublicDestinationMode = PublicDestinationFQDN
	k := NewDestinationKey(ip, ip, &Domain{FQDN: "sqs.us-east-1.amazonaws.com", SpecifyIP: true})
	assert.Equal(t, "sqs.us-east-1.amazonaws.com:443", k.ForMetrics().DestinationLabelValue())
	assert.Equal(t, "", k.ForMetrics().ActualDestinationLabelValue())
	// The connection keeps its real address for traces and diagnostics.
	assert.Equal(t, "3.5.6.7:443", k.ActualDestinationIfKnown().String())

	PublicDestinationMode = PublicDestinationIP
	k = NewDestinationKey(ip, ip, &Domain{FQDN: "sqs.us-east-1.amazonaws.com", SpecifyIP: true})
	assert.Equal(t, k, k.ForMetrics(), "default mode must not change the key")

	assert.False(t, k.IsMerged())
	PublicDestinationMode = PublicDestinationAggregate
	assert.True(t, k.IsMerged())
	priv := netaddr.MustParseIPPort("10.0.0.1:443")
	assert.False(t, NewDestinationKey(priv, priv, nil).IsMerged())
	// The raw key keeps its destination also when DropActualDestination removes the actual one.
	DropActualDestination = true
	PublicDestinationMode = PublicDestinationIP
	assert.False(t, k.IsMerged())
}

func TestSetPublicDestinationExemptDoesNotAliasOrKeepOld(t *testing.T) {
	prev := publicDestinationExempt
	defer func() { publicDestinationExempt = prev }()
	in := []netaddr.IPPrefix{netaddr.MustParseIPPrefix("52.1.2.0/24")}
	SetPublicDestinationExempt(in)
	old := publicDestinationExempt
	SetPublicDestinationExempt([]netaddr.IPPrefix{netaddr.MustParseIPPrefix("9.9.9.0/24")})
	assert.Equal(t, "52.1.2.0/24", old[0].String(), "earlier slice must not be overwritten")
	SetPublicDestinationExempt(nil)
	assert.Empty(t, publicDestinationExempt)
}

func TestNotPublicRanges(t *testing.T) {
	for _, ip := range []string{"198.18.0.1", "198.19.255.255", "0.1.2.3", "0.0.0.0", "::", "100.64.1.1", "fd00::1", "127.0.0.1", "10.1.1.1"} {
		assert.False(t, isPublicNonExempt(netaddr.MustParseIP(ip), nil), ip)
	}
	for _, ip := range []string{"198.17.255.255", "198.20.0.0", "3.5.6.7", "2600:1f18::1"} {
		assert.True(t, isPublicNonExempt(netaddr.MustParseIP(ip), nil), ip)
	}
	// Not merged, so private-like benchmark ranges keep their IP labels.
	k := DestinationKey{destination: HostPortFromIPPort(netaddr.MustParseIPPort("198.18.0.5:443"))}
	assert.Equal(t, k, k.mapPublic(PublicDestinationAggregate, nil))
}

func TestIsValidHostname(t *testing.T) {
	for _, s := range []string{"s3.amazonaws.com", "IP.ec2.internal", "a_b-c.d9", "x"} {
		assert.True(t, IsValidHostname(s), s)
	}
	long := make([]byte, 254)
	for i := range long {
		long[i] = 'a'
	}
	for _, s := range []string{"", "a:b", "bad\xff.com", "sp ace", "ünï.com", "a/b", string(long)} {
		assert.False(t, IsValidHostname(s), s)
	}
	assert.True(t, IsValidHostname(string(long[:253])))
}
