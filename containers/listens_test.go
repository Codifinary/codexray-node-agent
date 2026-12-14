package containers

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/codifinary/codexray-node-agent/proc"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
	"inet.af/netaddr"
)

func listenProcess(pid uint32, startedAt time.Time, netNs string) *Process {
	return &Process{Pid: pid, StartedAt: startedAt, netNsId: netNs}
}

// revalidateListens runs revalidateSockets' listen steps on a given socket scan: actualListens
// maps addresses to socket inodes, and owners stands in for reading the processes' fds.
func revalidateListens(c *Container, now time.Time, actualListens map[netaddr.IPPort]string,
	owners func(startedAt map[uint32]time.Time) map[string]uint32) {
	c.lock.Lock()
	pending := c.closeGoneListensLocked(now, actualListens)
	c.lock.Unlock()
	c.attributeMissingListens(now, pending, owners)
}

func TestDeadOwnerListenMovesToTheProcessHoldingTheSocket(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	addr := netaddr.MustParseIPPort("10.0.0.5:8080")
	c := newTestContainer()
	c.processes[200] = listenProcess(200, now.Add(-time.Hour), "NS(1:2)")
	// pid 100 opened the listen, forked 200 and exited: its entry is still open.
	c.listens[addr] = map[uint32]*ListenDetails{100: {}}
	assert.Equal(t, map[netaddr.IPPort]int{addr: 0}, c.getListens(), "an unregistered owner's listen reads as closed")

	rekeys := counterValue(t, agentMetrics.listenAttributions, attributionGCRekey)
	revalidateListens(c, now, map[netaddr.IPPort]string{addr: "777"}, func(map[uint32]time.Time) map[string]uint32 {
		return map[string]uint32{"777": 200}
	})
	assert.Equal(t, map[netaddr.IPPort]int{addr: 1}, c.getListens())
	assert.Contains(t, c.listens[addr], uint32(200))
	assert.NotContains(t, c.listens[addr], uint32(100), "the dead owner's entry is dropped")
	assert.Equal(t, rekeys+1, counterValue(t, agentMetrics.listenAttributions, attributionGCRekey))
}

func TestOwnedListenSkipsTheFdScan(t *testing.T) {
	addr := netaddr.MustParseIPPort("10.0.0.5:8080")
	c := newTestContainer()
	c.processes[200] = listenProcess(200, time.Unix(1, 0), "NS(1:2)")
	c.listens[addr] = map[uint32]*ListenDetails{200: {}}
	revalidateListens(c, time.Unix(2, 0), map[netaddr.IPPort]string{addr: "777"}, func(map[uint32]time.Time) map[string]uint32 {
		t.Fatal("no fds are read while every listen has a registered owner")
		return nil
	})
	assert.Equal(t, map[netaddr.IPPort]int{addr: 1}, c.getListens())
}

func TestVanishedListenClosesThenAgesOut(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	addr := netaddr.MustParseIPPort("10.0.0.5:8080")
	c := newTestContainer()
	c.processes[200] = listenProcess(200, now.Add(-time.Hour), "NS(1:2)")
	c.listens[addr] = map[uint32]*ListenDetails{200: {}}
	noOwners := func(map[uint32]time.Time) map[string]uint32 { return nil }

	revalidateListens(c, now, map[netaddr.IPPort]string{}, noOwners)
	assert.Equal(t, map[netaddr.IPPort]int{addr: 0}, c.getListens(), "closed, still reported for a while")
	revalidateListens(c, now.Add(gcInterval+time.Second), map[netaddr.IPPort]string{}, noOwners)
	assert.Empty(t, c.listens)
}

func counterOf(t *testing.T, c prometheus.Counter) float64 {
	t.Helper()
	var m dto.Metric
	require.NoError(t, c.Write(&m))
	return m.GetCounter().GetValue()
}

func TestOrphanedListenWithoutAHolderIsCounted(t *testing.T) {
	addr := netaddr.MustParseIPPort("10.0.0.5:8080")
	c := newTestContainer()
	c.processes[300] = listenProcess(300, time.Unix(1, 0), "NS(1:2)")
	c.listens[addr] = map[uint32]*ListenDetails{100: {}}
	before := counterOf(t, agentMetrics.listensUnattributed)
	revalidateListens(c, time.Unix(2, 0), map[netaddr.IPPort]string{addr: "777"}, func(map[uint32]time.Time) map[string]uint32 { return nil })
	assert.Equal(t, before+1, counterOf(t, agentMetrics.listensUnattributed))
	assert.Equal(t, map[netaddr.IPPort]int{addr: 0}, c.getListens(), "no registered process holds it")
}

func TestWildcardListenOfAnUnregisteredOwnerIsHidden(t *testing.T) {
	wildcard := netaddr.MustParseIPPort("0.0.0.0:8080")
	c := newTestContainer()
	c.listens[wildcard] = map[uint32]*ListenDetails{100: {NsIPs: []netaddr.IP{netaddr.MustParseIP("10.0.0.5")}}}
	assert.Empty(t, c.getListens(), "its IPs come only from registered owners")

	c.processes[100] = listenProcess(100, time.Unix(1, 0), "NS(1:2)")
	assert.Equal(t, map[netaddr.IPPort]int{netaddr.MustParseIPPort("10.0.0.5:8080"): 1}, c.getListens())
}

func TestMissingListenIsAddedForItsHolder(t *testing.T) {
	addr := netaddr.MustParseIPPort("10.0.0.5:8080")
	other := netaddr.MustParseIPPort("10.0.0.5:9090")
	c := newTestContainer()
	c.processes[200] = listenProcess(200, time.Unix(1, 0), "NS(1:2)")
	missing := counterValue(t, agentMetrics.listenAttributions, attributionGCMissing)
	// other belongs to a process outside the container that shares its network namespace.
	revalidateListens(c, time.Unix(2, 0), map[netaddr.IPPort]string{addr: "777", other: "888"}, func(map[uint32]time.Time) map[string]uint32 {
		return map[string]uint32{"777": 200}
	})
	assert.Equal(t, map[netaddr.IPPort]int{addr: 1}, c.getListens())
	assert.Equal(t, missing+1, counterValue(t, agentMetrics.listenAttributions, attributionGCMissing))
}

// orphanedListen is a container whose listen on addr has only the open entry of pid 100,
// which exited unseen, while pid 200 holds its socket "777".
func orphanedListen(addr netaddr.IPPort) *Container {
	c := newTestContainer()
	c.processes[200] = listenProcess(200, time.Unix(1, 0), "NS(1:2)")
	c.listens[addr] = map[uint32]*ListenDetails{100: {}}
	return c
}

func TestListenOwnersFdsAreReadWithoutTheLock(t *testing.T) {
	addr := netaddr.MustParseIPPort("10.0.0.5:8080")
	c := orphanedListen(addr)
	revalidateListens(c, time.Unix(2, 0), map[netaddr.IPPort]string{addr: "777"}, func(startedAt map[uint32]time.Time) map[string]uint32 {
		require.True(t, c.lock.TryLock(), "Collect and the event loop must not wait on the fd read")
		c.lock.Unlock()
		assert.Equal(t, map[uint32]time.Time{200: time.Unix(1, 0)}, startedAt, "the processes registered at the scan")
		return map[string]uint32{"777": 200}
	})
	assert.Contains(t, c.listens[addr], uint32(200))
}

func TestListenOpenedWhileFdsAreReadIsKept(t *testing.T) {
	addr := netaddr.MustParseIPPort("10.0.0.5:8080")
	c := orphanedListen(addr)
	c.processes[300] = listenProcess(300, time.Unix(1, 0), "NS(1:2)")
	rekeys := counterValue(t, agentMetrics.listenAttributions, attributionGCRekey)
	revalidateListens(c, time.Unix(2, 0), map[netaddr.IPPort]string{addr: "777"}, func(map[uint32]time.Time) map[string]uint32 {
		require.True(t, c.lock.TryLock())
		c.listens[addr][300] = &ListenDetails{} // its listen event, handled meanwhile
		c.lock.Unlock()
		return map[string]uint32{"777": 200}
	})
	assert.Contains(t, c.listens[addr], uint32(300))
	assert.NotContains(t, c.listens[addr], uint32(200), "an owned listen is not re-keyed")
	assert.Equal(t, rekeys, counterValue(t, agentMetrics.listenAttributions, attributionGCRekey))
}

func TestHolderThatExitsWhileFdsAreReadGetsNoListen(t *testing.T) {
	addr := netaddr.MustParseIPPort("10.0.0.5:8080")
	c := orphanedListen(addr)
	before := counterOf(t, agentMetrics.listensUnattributed)
	revalidateListens(c, time.Unix(2, 0), map[netaddr.IPPort]string{addr: "777"}, func(map[uint32]time.Time) map[string]uint32 {
		require.True(t, c.lock.TryLock())
		delete(c.processes, 200)
		c.lock.Unlock()
		return map[string]uint32{"777": 200}
	})
	assert.NotContains(t, c.listens[addr], uint32(200), "an unregistered owner's listen is never reported")
	assert.Equal(t, before+1, counterOf(t, agentMetrics.listensUnattributed))
}

func TestContainerClosedWhileFdsAreReadIsLeftAlone(t *testing.T) {
	addr := netaddr.MustParseIPPort("10.0.0.5:8080")
	c := orphanedListen(addr)
	c.done = make(chan struct{})
	rekeys := counterValue(t, agentMetrics.listenAttributions, attributionGCRekey)
	revalidateListens(c, time.Unix(2, 0), map[netaddr.IPPort]string{addr: "777"}, func(map[uint32]time.Time) map[string]uint32 {
		close(c.done)
		return map[string]uint32{"777": 200}
	})
	assert.NotContains(t, c.listens[addr], uint32(200))
	assert.Equal(t, rekeys, counterValue(t, agentMetrics.listenAttributions, attributionGCRekey))
}

func TestPickInodeOwnersPrefersTheOldestProcess(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	owners := pickInodeOwners(map[uint32][]proc.Fd{
		30: {{SocketInode: "777"}, {SocketInode: "999"}},
		20: {{SocketInode: "777"}, {}},
		10: {{SocketInode: "888"}},
		40: {{SocketInode: "888"}},
	}, map[uint32]time.Time{20: start, 30: start.Add(time.Second), 10: start, 40: start})
	assert.Equal(t, map[string]uint32{"777": 20, "888": 10, "999": 30}, owners)
}

func TestLoopbackListensOnlyInTheHostNamespace(t *testing.T) {
	previous := hostNetNsId
	hostNetNsId = "NS(host)"
	t.Cleanup(func() { hostNetNsId = previous })
	loopback := netaddr.MustParseIPPort("127.0.0.1:8080")

	c := newTestContainer()
	c.processes[200] = listenProcess(200, time.Unix(1, 0), "NS(1:2)")
	c.listens[loopback] = map[uint32]*ListenDetails{200: {}}
	assert.Empty(t, c.getListens(), "a container's own loopback can't be reached from outside")

	c.processes[200] = listenProcess(200, time.Unix(1, 0), "NS(host)")
	assert.Equal(t, map[netaddr.IPPort]int{loopback: 1}, c.getListens())
}

func TestOwnerExitAsksForAResync(t *testing.T) {
	addr := netaddr.MustParseIPPort("10.0.0.5:8080")
	stubProcesses(t, nil, nil)
	c := newTestContainer()
	c.listenResyncCh = make(chan struct{}, 1)
	worker := listenProcess(300, time.Unix(1, 0), "NS(1:2)")
	worker.ctx, worker.cancelFunc = context.WithCancel(context.Background())
	owner := listenProcess(200, time.Unix(1, 0), "NS(1:2)")
	owner.ctx, owner.cancelFunc = context.WithCancel(context.Background())
	c.processes[300], c.processes[200] = worker, owner
	c.listens[addr] = map[uint32]*ListenDetails{200: {}}

	c.onProcessExit(300, false)
	assert.Empty(t, c.listenResyncCh, "a process without listens")
	c.onProcessExit(200, false)
	assert.Len(t, c.listenResyncCh, 1, "the listen's owner")
}

func TestListenResyncsOfAContainerAreSpacedOut(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	p := listenResyncPacer{limiter: rate.NewLimiter(rate.Inf, 0)}
	assert.Equal(t, listenResyncDelay, p.wait(now), "no resync ran yet")
	p.last = now.Add(-10 * time.Second)
	assert.Equal(t, listenResyncMinInterval-10*time.Second, p.wait(now), "the last one ran 10s ago")
	p.last = now.Add(-time.Minute)
	assert.Equal(t, listenResyncDelay, p.wait(now))
}

func TestNodeWideLimitHoldsListenResyncsBack(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	p := listenResyncPacer{limiter: rate.NewLimiter(rate.Every(time.Second), 1)}
	ran := counterValue(t, agentMetrics.listenResyncs, resyncRun)
	throttled := counterValue(t, agentMetrics.listenResyncs, resyncThrottled)

	assert.True(t, p.admit(now))
	assert.Equal(t, now, p.last)
	assert.False(t, p.admit(now.Add(100*time.Millisecond)), "the node-wide budget is spent")
	assert.Equal(t, now, p.last, "a resync held back didn't run")
	assert.True(t, p.admit(now.Add(time.Second)))
	assert.Equal(t, now.Add(time.Second), p.last)
	assert.Equal(t, ran+2, counterValue(t, agentMetrics.listenResyncs, resyncRun))
	assert.Equal(t, throttled+1, counterValue(t, agentMetrics.listenResyncs, resyncThrottled))
}

func TestLateListenOfAnExitedProcessResyncsItsContainer(t *testing.T) {
	const gonePid = 4_000_000 // beyond any pid_max, so its cgroup can't be read
	c := newTestContainer()
	c.listenResyncCh = make(chan struct{}, 1)
	r := &Registry{containersByPid: map[uint32]*Container{}, containersByPidIgnored: map[uint32]*time.Time{},
		exitedPids: map[uint32]exitedPid{}, recentStarts: map[*Container]time.Time{}}
	resyncs := counterValue(t, agentMetrics.listenOpenEvents, listenResyncRequested)
	unknown := counterValue(t, agentMetrics.listenOpenEvents, listenNoContainer)

	r.handleListenOpen(gonePid, netaddr.MustParseIPPort("[::]:8080"))
	assert.Empty(t, c.listenResyncCh, "a pid the registry never saw, and no container started a process")
	assert.Equal(t, unknown+1, counterValue(t, agentMetrics.listenOpenEvents, listenNoContainer))

	r.rememberExitedPid(gonePid, c, time.Now())
	r.handleListenOpen(gonePid, netaddr.MustParseIPPort("[::]:8080"))
	assert.Len(t, c.listenResyncCh, 1, "the container it exited from")
	assert.Equal(t, resyncs+1, counterValue(t, agentMetrics.listenOpenEvents, listenResyncRequested))
}

func TestLateListenOfAnUnseenProcessResyncsRecentlyStartedContainers(t *testing.T) {
	now := time.Now()
	recent, idle := newTestContainer(), newTestContainer()
	recent.listenResyncCh, idle.listenResyncCh = make(chan struct{}, 1), make(chan struct{}, 1)
	r := &Registry{exitedPids: map[uint32]exitedPid{},
		recentStarts: map[*Container]time.Time{recent: now.Add(-time.Second), idle: now.Add(-recentStartWindow)}}

	assert.True(t, r.requestListenResyncsFor(4_000_000, now))
	assert.Len(t, recent.listenResyncCh, 1, "it just started a process: maybe the one the socket went to")
	assert.Empty(t, idle.listenResyncCh)
	assert.NotContains(t, r.recentStarts, idle, "stale entries are dropped")
	assert.False(t, (&Registry{exitedPids: map[uint32]exitedPid{}, recentStarts: map[*Container]time.Time{}}).requestListenResyncsFor(1, now))
	assert.False(t, (&Registry{exitedPids: map[uint32]exitedPid{},
		recentStarts: map[*Container]time.Time{idle: now.Add(-recentStartWindow)}}).requestListenResyncsFor(1, now),
		"only stale entries: nothing to resync")
}

func TestListenOfAnIgnoredProcessResyncsNothing(t *testing.T) {
	const ignoredPid = 4_000_000
	now := time.Now()
	recent := newTestContainer()
	recent.listenResyncCh = make(chan struct{}, 1)
	r := &Registry{containersByPid: map[uint32]*Container{},
		containersByPidIgnored: map[uint32]*time.Time{ignoredPid: &now},
		exitedPids:             map[uint32]exitedPid{}, recentStarts: map[*Container]time.Time{recent: now}}
	ignored := counterValue(t, agentMetrics.listenOpenEvents, listenIgnored)
	resyncs := counterValue(t, agentMetrics.listenOpenEvents, listenResyncRequested)

	r.handleListenOpen(ignoredPid, netaddr.MustParseIPPort("0.0.0.0:8080"))
	assert.Empty(t, recent.listenResyncCh, "no container's resync can find an ignored process's socket")
	assert.Equal(t, ignored+1, counterValue(t, agentMetrics.listenOpenEvents, listenIgnored))
	assert.Equal(t, resyncs, counterValue(t, agentMetrics.listenOpenEvents, listenResyncRequested))
}

func TestRecentStartsArePrunedWithoutListens(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	recent, idle := newTestContainer(), newTestContainer()
	r := &Registry{recentStarts: map[*Container]time.Time{
		recent: now.Add(-time.Second), idle: now.Add(-recentStartWindow)}}
	r.pruneRecentStarts(now)
	_, keptRecent := r.recentStarts[recent]
	_, keptIdle := r.recentStarts[idle]
	assert.True(t, keptRecent)
	assert.False(t, keptIdle, "gc prunes it even when no listen ever asks for a resync")
}

func TestExitedPidsArePruned(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	r := &Registry{exitedPids: map[uint32]exitedPid{}}
	r.rememberExitedPid(1, nil, now)
	r.rememberExitedPid(2, nil, now.Add(exitedPidTTL))
	assert.Equal(t, []uint32{2}, keysOf(r.exitedPids), "the first is past its TTL")
}

func TestExitedPidsAreCapped(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c, other := newTestContainer(), newTestContainer()
	r := &Registry{exitedPids: map[uint32]exitedPid{}}
	for pid := uint32(1); pid <= maxExitedPids; pid++ {
		r.rememberExitedPid(pid, c, now)
	}
	r.rememberExitedPid(maxExitedPids+1, c, now.Add(time.Second))
	assert.Len(t, r.exitedPids, maxExitedPids)
	assert.NotContains(t, r.exitedPids, uint32(maxExitedPids+1), "no room for a new pid")
	r.rememberExitedPid(1, other, now.Add(time.Second))
	assert.Same(t, other, r.exitedPids[1].container, "a known pid is still updated")

	r.rememberExitedPid(maxExitedPids+1, c, now.Add(exitedPidTTL))
	assert.Equal(t, []uint32{1, maxExitedPids + 1}, sortedKeys(r.exitedPids), "past the TTL, the old ones are pruned")
}

func TestGcPrunesExitedPidsWithoutExits(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	r := &Registry{exitedPids: map[uint32]exitedPid{1: {at: now.Add(-exitedPidTTL)}, 2: {at: now}}}
	r.pruneExitedPids(now)
	assert.Equal(t, []uint32{2}, keysOf(r.exitedPids))
}

func sortedKeys(m map[uint32]exitedPid) []uint32 {
	res := keysOf(m)
	sort.Slice(res, func(i, j int) bool { return res[i] < res[j] })
	return res
}

func keysOf(m map[uint32]exitedPid) []uint32 {
	var res []uint32
	for k := range m {
		res = append(res, k)
	}
	return res
}
