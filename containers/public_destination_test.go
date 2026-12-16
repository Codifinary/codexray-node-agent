// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package containers

import (
	"testing"
	"time"

	"github.com/codifinary/codexray-node-agent/common"
	"github.com/codifinary/codexray-node-agent/ebpftracer/l7"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
	"inet.af/netaddr"
)

func setPubDestMode(t *testing.T, mode string) {
	t.Helper()
	prev, prevDrop := common.PublicDestinationMode, common.DropActualDestination
	t.Cleanup(func() { common.PublicDestinationMode, common.DropActualDestination = prev, prevDrop })
	common.PublicDestinationMode = mode
	common.DropActualDestination = false
}

func newPubDestContainer() *Container {
	return &Container{
		id:                       "/k8s/test",
		connectionStats:          map[common.DestinationKey]*ConnectionStats{},
		failedConnectionAttempts: map[common.HostPort]int64{},
		lastConnectionAttempts:   map[common.HostPort]time.Time{},
		lastMetricAttempts:       map[common.HostPort]time.Time{},
		activeConnections:        map[ConnectionKey]*ActiveConnection{},
		connectionsByPidFd:       map[PidFd]*ActiveConnection{},
		dnsStats:                 &L7Metrics{},
		metadata:                 &ContainerMetadata{},
	}
}

// open mimics what onConnectionOpen does to the stats and attempt maps.
func (c *Container) openForTest(key common.DestinationKey, failed bool, at time.Time) {
	mk := key.ForMetrics()
	if failed {
		c.failedConnectionAttempts[mk.Destination()]++
	} else {
		s := c.connectionStats[mk]
		if s == nil {
			s = &ConnectionStats{}
			c.connectionStats[mk] = s
		}
		s.Count++
	}
	c.recordAttempt(key, mk, at)
}

// fqdn mode: a multi-IP answer (SpecifyIP=false) key and a single-IP answer key merge into
// the same s3:443 stats entry. GC must not delete it while either still feeds it.
func TestFQDNMergedEntrySurvivesGCWhileFed(t *testing.T) {
	setPubDestMode(t, common.PublicDestinationFQDN)
	c := newPubDestContainer()
	ip := netaddr.MustParseIPPort("3.5.6.7:443")
	multi := common.NewDestinationKey(ip, ip, &common.Domain{FQDN: "s3.amazonaws.com", SpecifyIP: false})
	single := common.NewDestinationKey(ip, ip, &common.Domain{FQDN: "s3.amazonaws.com", SpecifyIP: true})
	require.Equal(t, multi.ForMetrics(), single.ForMetrics(), "both feed one series")

	now := time.Now()
	c.openForTest(multi, false, now.Add(-20*time.Minute)) // stale fqdn:443
	c.openForTest(single, false, now)                     // fresh raw IP
	c.connectionStats[single.ForMetrics()].BytesSent = 1 << 20
	c.gc(now)
	st, ok := c.connectionStats[single.ForMetrics()]
	require.True(t, ok, "merged entry deleted while a fresh connection still feeds it -> counter reset")
	assert.Equal(t, uint64(1<<20), st.BytesSent)
	assert.Contains(t, c.lastConnectionAttempts, single.Destination(), "raw IP attempt is kept for the IP->FQDN map")
}

func TestMergedEntriesExpireWhenIdle(t *testing.T) {
	for _, mode := range []string{common.PublicDestinationFQDN, common.PublicDestinationAggregate} {
		t.Run(mode, func(t *testing.T) {
			setPubDestMode(t, mode)
			c := newPubDestContainer()
			a := netaddr.MustParseIPPort("3.5.6.7:443")
			b := netaddr.MustParseIPPort("52.9.9.9:443")
			dom := &common.Domain{FQDN: "s3.amazonaws.com", SpecifyIP: true}
			ka, kb := common.NewDestinationKey(a, a, dom), common.NewDestinationKey(b, b, dom)
			c.dnsHosts = map[string]struct{}{"s3.amazonaws.com": {}}
			now := time.Now()
			c.openForTest(ka, false, now.Add(-20*time.Minute))
			c.openForTest(kb, false, now.Add(-15*time.Minute))
			c.openForTest(ka, true, now.Add(-12*time.Minute))
			c.l7Stats = L7Stats{l7.ProtocolHTTP: {ka.ForMetrics(): &L7Metrics{}}}
			require.Len(t, c.connectionStats, 1)

			// One of the IPs is fresh: the merged series stays.
			c.openForTest(kb, false, now.Add(-time.Minute))
			c.gc(now)
			assert.Len(t, c.connectionStats, 1)
			assert.Len(t, c.failedConnectionAttempts, 1)
			assert.Len(t, c.l7Stats[l7.ProtocolHTTP], 1)

			// Nothing has fed it for the GC period: all of it goes.
			c.gc(now.Add(2 * gcInterval))
			assert.Empty(t, c.connectionStats)
			assert.Empty(t, c.failedConnectionAttempts)
			assert.Empty(t, c.l7Stats[l7.ProtocolHTTP])
			assert.Empty(t, c.lastConnectionAttempts)
			assert.Empty(t, c.lastMetricAttempts)
		})
	}
}

// Mode ip: label and raw keys are the same, GC behaves as before the mode existed.
func TestGCModeIPUnchanged(t *testing.T) {
	setPubDestMode(t, common.PublicDestinationIP)
	c := newPubDestContainer()
	stale := netaddr.MustParseIPPort("3.5.6.7:443")
	fresh := netaddr.MustParseIPPort("52.9.9.9:443")
	now := time.Now()
	ks, kf := common.NewDestinationKey(stale, stale, nil), common.NewDestinationKey(fresh, fresh, nil)
	c.openForTest(ks, false, now.Add(-20*time.Minute))
	c.openForTest(ks, true, now.Add(-20*time.Minute))
	c.openForTest(kf, false, now)
	c.gc(now)
	assert.NotContains(t, c.connectionStats, ks)
	assert.Contains(t, c.connectionStats, kf)
	assert.Empty(t, c.failedConnectionAttempts)
	assert.Equal(t, c.lastConnectionAttempts, c.lastMetricAttempts)
	assert.Len(t, c.lastConnectionAttempts, 1)
}

func TestFailedConnectsMerged(t *testing.T) {
	setPubDestMode(t, common.PublicDestinationAggregate)
	c := newPubDestContainer()
	for _, s := range []string{"3.5.6.7:443", "52.9.9.9:443", "18.1.1.1:443"} {
		p := netaddr.MustParseIPPort(s)
		c.openForTest(common.NewDestinationKey(p, p, nil), true, time.Now())
	}
	p := netaddr.MustParseIPPort("3.5.6.7:5432")
	c.openForTest(common.NewDestinationKey(p, p, nil), true, time.Now())
	assert.Equal(t, map[common.HostPort]int64{
		common.HostPortFromIPPort(netaddr.MustParseIPPort("0.0.0.0:443")):  3,
		common.HostPortFromIPPort(netaddr.MustParseIPPort("0.0.0.0:5432")): 1,
	}, c.failedConnectionAttempts)
	// The aggregate token is never a ping target.
	assert.Empty(t, c.pingCandidates())
}

func TestActiveConnectionsGaugeMerged(t *testing.T) {
	setPubDestMode(t, common.PublicDestinationAggregate)
	c := newPubDestContainer()
	for i, s := range []string{"3.5.6.7:443", "52.9.9.9:443", "10.0.0.5:443"} {
		p := netaddr.MustParseIPPort(s)
		src := netaddr.MustParseIPPort("10.1.1.1:5000")
		src = netaddr.IPPortFrom(src.IP(), src.Port()+uint16(i))
		c.activeConnections[ConnectionKey{src: src, dst: p}] = &ActiveConnection{DestinationKey: common.NewDestinationKey(p, p, nil)}
	}
	closed := netaddr.MustParseIPPort("18.1.1.1:443")
	c.activeConnections[ConnectionKey{src: netaddr.MustParseIPPort("10.1.1.1:6000"), dst: closed}] =
		&ActiveConnection{DestinationKey: common.NewDestinationKey(closed, closed, nil), Closed: time.Now()}

	ch := make(chan prometheus.Metric, 100)
	c.collectNonResourceMetrics(ch)
	close(ch)
	got := map[string]float64{}
	for m := range ch {
		if m.Desc().String() != metrics.NetConnectionsActive.String() {
			continue
		}
		var d dto.Metric
		require.NoError(t, m.Write(&d))
		l := map[string]string{}
		for _, lp := range d.Label {
			l[lp.GetName()] = lp.GetValue()
		}
		got[l["destination"]+"|"+l["actual_destination"]] = d.GetGauge().GetValue()
	}
	assert.Equal(t, map[string]float64{
		"0.0.0.0:443|":              2,
		"10.0.0.5:443|10.0.0.5:443": 1,
	}, got)
}

func TestPingCandidates(t *testing.T) {
	pub := netaddr.MustParseIPPort("3.5.6.7:443")
	priv := netaddr.MustParseIPPort("10.0.0.5:443")
	hairpin := netaddr.MustParseIPPort("10.0.0.6:8443")
	build := func() *Container {
		c := newPubDestContainer()
		for i, k := range []common.DestinationKey{
			common.NewDestinationKey(pub, pub, nil),
			common.NewDestinationKey(priv, priv, nil),
			common.NewDestinationKey(pub, hairpin, nil),
		} {
			c.activeConnections[ConnectionKey{src: netaddr.MustParseIPPort("10.1.1.1:5000"), dst: netaddr.IPPortFrom(pub.IP(), uint16(1000+i))}] = &ActiveConnection{DestinationKey: k}
		}
		return c
	}
	ips := func(c *Container) []string {
		var r []string
		for ip := range c.pingCandidates() {
			r = append(r, ip.String())
		}
		return r
	}

	setPubDestMode(t, common.PublicDestinationIP)
	assert.ElementsMatch(t, []string{"3.5.6.7", "10.0.0.5", "10.0.0.6"}, ips(build()))

	setPubDestMode(t, common.PublicDestinationAggregate)
	assert.ElementsMatch(t, []string{"10.0.0.5", "10.0.0.6"}, ips(build()), "only merged connections are not pinged; the hairpin stays")

	// With drop the label key carries no actual IP, but a not merged connection is still pinged.
	setPubDestMode(t, common.PublicDestinationIP)
	common.DropActualDestination = true
	assert.ElementsMatch(t, []string{"3.5.6.7", "10.0.0.5", "10.0.0.6"}, ips(build()))
}

func dnsAnswer(t *testing.T, name string, ips ...[4]byte) *l7.RequestData {
	t.Helper()
	n := dnsmessage.Name{Length: uint8(len(name) + 1)}
	copy(n.Data[:], name+".")
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	for _, ip := range ips {
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.AResource{A: ip},
		})
	}
	b, err := msg.Pack()
	require.NoError(t, err)
	return &l7.RequestData{Protocol: l7.ProtocolDNS, Payload: b}
}

func TestOnDNSRequestSinkholeNotStored(t *testing.T) {
	c := newPubDestContainer()
	m := c.onDNSRequest(dnsAnswer(t, "Blocked.Example.com", [4]byte{0, 0, 0, 0}))
	assert.Empty(t, m, "0.0.0.0 must not be named after the blocked domain")

	m = c.onDNSRequest(dnsAnswer(t, "Mixed.Example.com", [4]byte{0, 0, 0, 0}, [4]byte{3, 5, 6, 7}))
	require.Len(t, m, 1)
	d := m[netaddr.MustParseIP("3.5.6.7")]
	require.NotNil(t, d)
	assert.Equal(t, "Mixed.Example.com", d.FQDN, "mode ip keeps the name as resolved")
	assert.True(t, d.SpecifyIP, "the unspecified answer does not make this a multi-IP domain")
}

func TestOnDNSRequestRejectsBadNames(t *testing.T) {
	c := newPubDestContainer()
	for _, name := range []string{"bad\xff.example.com", "host:8080.example.com", "sp ace.example.com", "ünï.example.com"} {
		assert.Empty(t, c.onDNSRequest(dnsAnswer(t, name, [4]byte{3, 5, 6, 7})), name)
	}
	assert.Empty(t, c.dnsHosts)
	assert.NotEmpty(t, c.onDNSRequest(dnsAnswer(t, "ok.example.com", [4]byte{3, 5, 6, 7})))
}

func TestFQDNHostMustBeInContainerDomains(t *testing.T) {
	setPubDestMode(t, common.PublicDestinationFQDN)
	c := newPubDestContainer()
	ip := netaddr.MustParseIPPort("3.5.6.7:443")
	key := common.NewDestinationKey(ip, ip, &common.Domain{FQDN: "s3.amazonaws.com", SpecifyIP: true})
	label := func() string {
		k := key
		if h := k.FQDNHint(); h != "" && !c.dnsHostAllowed(h) {
			k = k.WithoutFQDNHint()
		}
		return k.ForMetrics().DestinationLabelValue()
	}

	assert.Equal(t, "0.0.0.0:443", label(), "resolved by another container only")

	c.onDNSRequest(dnsAnswer(t, "s3.amazonaws.com", [4]byte{3, 5, 6, 7}))
	assert.Equal(t, "s3.amazonaws.com:443", label())

	// The set overflowed: a new name is not admitted, but names already seen keep labelling
	// their series (no traffic moving between series when the cap is reached).
	prev := common.DNSMaxDomainsPerContainer
	defer func() { common.DNSMaxDomainsPerContainer = prev }()
	common.DNSMaxDomainsPerContainer = 1
	c.onDNSRequest(dnsAnswer(t, "other.example.com", [4]byte{3, 5, 6, 8}))
	assert.True(t, c.dnsOverflowLogged)
	assert.NotContains(t, c.dnsHosts, "other.example.com")
	assert.Equal(t, "s3.amazonaws.com:443", label())
}
