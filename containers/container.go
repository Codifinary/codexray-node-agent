// Copyright Codexray
// Derived from coroot/coroot-node-agent (https://github.com/coroot/coroot-node-agent).
// SPDX-License-Identifier: Apache-2.0

package containers

import (
	"errors"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codifinary/codexray-node-agent/cgroup"
	"github.com/codifinary/codexray-node-agent/common"
	"github.com/codifinary/codexray-node-agent/diag"
	"github.com/codifinary/codexray-node-agent/ebpftracer"
	"github.com/codifinary/codexray-node-agent/ebpftracer/l7"
	"github.com/codifinary/codexray-node-agent/flags"
	"github.com/codifinary/codexray-node-agent/logs"
	"github.com/codifinary/codexray-node-agent/node"
	"github.com/codifinary/codexray-node-agent/pinger"
	"github.com/codifinary/codexray-node-agent/proc"
	"github.com/codifinary/codexray-node-agent/tracing"
	"github.com/codifinary/logparser"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/vishvananda/netns"
	"golang.org/x/exp/maps"
	"golang.org/x/time/rate"
	"inet.af/netaddr"
	"k8s.io/klog/v2"
)

var (
	gcInterval                = 10 * time.Minute
	pingTimeout               = 300 * time.Millisecond
	multilineCollectorTimeout = time.Second
	gpuStatsWindow            = 15 * time.Second
)

type ContainerID string

type ContainerNetwork struct {
	NetworkID string
}

type ContainerMetadata struct {
	name string
	// runtimeID is the runtime's own container id (Docker's 64-hex id), imageID the local image id.
	runtimeID          string
	imageID            string
	otelServiceName    string
	otelServiceVersion string
	labels             map[string]string
	volumes            map[string]string
	logPath            string
	image              string
	logDecoder         logparser.Decoder
	hostListens        map[string][]netaddr.IPPort
	networks           map[string]ContainerNetwork
	env                map[string]string
	systemdTriggeredBy string
}

type Delays struct {
	cpu  time.Duration
	disk time.Duration
}

type LogParser struct {
	parser *logparser.Parser
	stop   func()
	once   sync.Once
}

func (p *LogParser) Stop() {
	p.once.Do(func() {
		if p.stop != nil {
			p.stop()
		}
		p.parser.Stop()
		diag.LogParsersActive.Dec()
	})
}

func newLogParser(parser *logparser.Parser, stop func()) *LogParser {
	diag.LogParsersActive.Inc()
	return &LogParser{parser: parser, stop: stop}
}

type ConnectionKey struct {
	src netaddr.IPPort
	dst netaddr.IPPort
}

type ActiveConnection struct {
	DestinationKey common.DestinationKey
	Pid            uint32
	Fd             uint64
	Timestamp      uint64
	Closed         time.Time

	BytesSent     uint64
	BytesReceived uint64

	http2Parser    *l7.Http2Parser
	postgresParser *l7.PostgresParser
	mysqlParser    *l7.MysqlParser
}

type ListenDetails struct {
	ClosedAt time.Time
	NsIPs    []netaddr.IP
}

type PidFd struct {
	Pid uint32
	Fd  uint64
}

const (
	pendingL7TTL             = 5 * time.Second
	maxPendingL7PerContainer = 1000
)

const (
	ignoredConnectionTTL        = 30 * time.Second // kept after close for late L7 events
	maxIgnoredConnsPerContainer = 100000
)

type ignoredConnection struct {
	closed time.Time
}

type pendingL7Events struct {
	added    time.Time
	requests []*l7.RequestData
}

// pidFdTs identifies one connection: the same pid/fd pair is reused by every new
// connection a process opens after closing the previous one.
type pidFdTs struct {
	Pid uint32
	Fd  uint64
	Ts  uint64
}

type ConnectionStats struct {
	Count           uint64
	TotalTime       time.Duration
	Retransmissions uint64
	BytesSent       uint64
	BytesReceived   uint64
}

type Container struct {
	id       ContainerID
	appId    string
	cgroup   *cgroup.Cgroup
	metadata *ContainerMetadata

	processes map[uint32]*Process

	startedAt      time.Time
	firstStartedAt time.Time // not moved by restarts, so a crash-looping container stays old enough to report
	countersStart  time.Time // when its cgroup counters started counting; never moved later, or it would read as a reset
	zombieAt       time.Time
	restarts       int

	// Copies of the start time used for --min-container-age (startedAt, or the cgroup
	// creation time) and of zombieAt, as UnixNano, so that callbacks running under other
	// locks (the log parser's) can check the age without taking c.lock. See publishAge.
	ageStartNano  atomic.Int64
	ageZombieNano atomic.Int64

	delays      Delays
	delaysByPid map[uint32]Delays

	listens map[netaddr.IPPort]map[uint32]*ListenDetails

	connectionStats          map[common.DestinationKey]*ConnectionStats
	failedConnectionAttempts map[common.HostPort]int64
	// lastConnectionAttempts is keyed by the raw destination (the IP->FQDN map GC uses it);
	// lastMetricAttempts by the label destination (key.ForMetrics().Destination()), which
	// differs when public destinations are merged. Both are identical in mode ip.
	lastConnectionAttempts map[common.HostPort]time.Time
	lastMetricAttempts     map[common.HostPort]time.Time
	activeConnections      map[ConnectionKey]*ActiveConnection
	connectionsByPidFd     map[PidFd]*ActiveConnection
	// replacedConnections holds connections whose pid/fd has been taken over by a newer
	// connection. L7 events are read from a separate perf buffer than connection events
	// and can arrive after the next connection on the same fd has been opened; without
	// this index such events (typical for clients that open one connection per request)
	// failed the timestamp check and were dropped.
	replacedConnections map[pidFdTs]*ActiveConnection
	// pendingL7 holds L7 events that arrived before their connection's open event.
	pendingL7      map[pidFdTs]*pendingL7Events
	pendingL7Count int
	// pendingL7Expired is when expirePendingL7 last ran.
	pendingL7Expired time.Time
	// ignoredConnections holds connections deliberately not tracked (port/IP filters,
	// loopback inside a pod network namespace, unknown process), so that their L7 events
	// are counted as ignored instead of being deferred and then reported as unmatched.
	ignoredConnections map[pidFdTs]*ignoredConnection

	l7Stats L7Stats
	// l7DisabledByConfig: --l7-disabled-containers matches this container.
	l7DisabledByConfig bool
	dnsStats           *L7Metrics
	// dnsDomains holds the domain label values seen by this container, for DNS_MAX_DOMAINS_PER_CONTAINER.
	dnsDomains map[string]struct{}
	// dnsHosts holds the lowercase hostnames of dnsDomains that are valid labels, the only
	// ones --public-destination-mode=fqdn may use for this container.
	dnsHosts          map[string]struct{}
	dnsOverflowLogged bool

	gpuStats map[string]*GpuUsage

	oomKills    int
	nodejsStats *ebpftracer.NodejsStats
	pythonStats *ebpftracer.PythonStats

	mounts     map[string]proc.MountInfo
	seenMounts map[uint64]struct{}

	logParsers map[string]*LogParser

	tracer *tracing.Tracer

	registry *Registry

	lock sync.Mutex
	// listenResyncCh asks the container goroutine to revalidate listens soon: a listen's owner exited.
	listenResyncCh chan struct{}
	// metadataRefreshInFlight: a re-inspection after a restart is running.
	metadataRefreshInFlight bool

	done      chan struct{}
	closeOnce sync.Once
}

func NewContainer(id ContainerID, cg *cgroup.Cgroup, md *ContainerMetadata, pid uint32, registry *Registry) (*Container, error) {
	netNs, err := proc.GetNetNs(pid)
	if err != nil {
		return nil, err
	}
	defer netNs.Close()

	cid := string(id)
	appId := common.ContainerIdToOtelServiceName(cid)
	if appId == cid {
		appId = ""
	}
	c := &Container{
		id:       id,
		appId:    appId,
		cgroup:   cg,
		metadata: md,

		processes: map[uint32]*Process{},

		delaysByPid: map[uint32]Delays{},

		listens: map[netaddr.IPPort]map[uint32]*ListenDetails{},

		connectionStats:          map[common.DestinationKey]*ConnectionStats{},
		failedConnectionAttempts: map[common.HostPort]int64{},
		lastConnectionAttempts:   map[common.HostPort]time.Time{},
		lastMetricAttempts:       map[common.HostPort]time.Time{},
		activeConnections:        map[ConnectionKey]*ActiveConnection{},
		connectionsByPidFd:       map[PidFd]*ActiveConnection{},
		replacedConnections:      map[pidFdTs]*ActiveConnection{},
		l7Stats:                  L7Stats{},
		l7DisabledByConfig:       common.L7DisabledByConfig(cid),
		dnsStats:                 &L7Metrics{},
		dnsDomains:               map[string]struct{}{},

		gpuStats: map[string]*GpuUsage{},

		mounts:     map[string]proc.MountInfo{},
		seenMounts: map[uint64]struct{}{},

		logParsers: map[string]*LogParser{},

		tracer: tracing.GetContainerTracer(string(id)),

		registry: registry,

		listenResyncCh: make(chan struct{}, 1),
		done:           make(chan struct{}),
	}
	diag.ContainersActive.Inc()
	c.lock.Lock()
	c.publishAge()
	c.runLogParser("")
	c.lock.Unlock()

	go func() {
		ticker := time.NewTicker(gcInterval)
		defer ticker.Stop()
		pacer := listenResyncPacer{limiter: listenResyncLimiter}
		var resync <-chan time.Time
		for {
			select {
			case <-c.done:
				return
			case t := <-ticker.C:
				c.gc(t)
			case <-c.listenResyncCh:
				if resync == nil {
					resync = time.After(pacer.wait(time.Now()))
				}
			case t := <-resync:
				if !pacer.admit(t) {
					resync = time.After(listenResyncRetry)
					continue
				}
				resync = nil
				c.revalidateSockets(t, false)
			}
		}
	}()

	return c, nil
}

// Close releases everything the container owns: log parsers (tailers, journald subscriptions and
// their goroutines), any processes still attached (and their uprobes), and the gc goroutine.
// It is idempotent and safe to call concurrently with Collect.
// stopLogParsers stops the container's log parsers, for CODEXRAY_LOG_MONITORING=disabled
// found after they started. c.lock must be held; the parsers stop outside it.
func (c *Container) stopLogParsers() {
	parsers := c.logParsers
	c.logParsers = map[string]*LogParser{}
	klog.InfoS("stopping log monitoring due to CODEXRAY_LOG_MONITORING=disabled", "cg", c.cgroup.Id)
	go func() {
		for _, p := range parsers {
			p.Stop()
		}
	}()
}

func (c *Container) Close() {
	c.closeOnce.Do(func() {
		c.lock.Lock()
		parsers := c.logParsers
		c.logParsers = map[string]*LogParser{}
		processes := c.processes
		c.processes = map[uint32]*Process{}
		c.lock.Unlock()
		for _, p := range parsers {
			p.Stop()
		}
		for _, p := range processes {
			p.Close()
		}
		close(c.done)
		diag.ContainersActive.Dec()
	})
}

func (c *Container) Dead(now time.Time) bool {
	return !c.zombieAt.IsZero() && now.Sub(c.zombieAt) > gcInterval
}

// youngerThanLocked reports whether the container ran for less than minAge (0 disables the check).
func (c *Container) youngerThanLocked(minAge time.Duration, now time.Time) bool {
	if minAge <= 0 {
		return false
	}
	return youngerThan(c.ageStart(), c.zombieAt, now, minAge)
}

// reportsInfoLocked keeps a container whose last process exited from reading as running until gc.
func (c *Container) reportsInfoLocked() bool {
	return c.zombieAt.IsZero() && (c.metadata.image != "" || c.metadata.systemdTriggeredBy != "")
}

func (c *Container) Describe(ch chan<- *prometheus.Desc) {
	// some fixed metric description is required here to register/unregister the collector correctly
	ch <- prometheus.NewDesc("container", "", nil, nil)
}

// youngerThanMinAge reports whether the container is younger than --min-container-age.
// Must be called with c.lock held.
func (c *Container) youngerThanMinAge(now time.Time) bool {
	return c.youngerThanLocked(minContainerAge(), now)
}

// ageStart is the start time used for --min-container-age. It falls back to the cgroup mtime
// when taskstats hasn't populated startedAt (PID-vs-TGID races, restricted netlink caps,
// missing CONFIG_TASKSTATS_NETLINK). Without this, every container whose first taskstats lookup
// failed would be permanently filtered, dropping all of its metrics, not just for ~30s.
// Must be called with c.lock held.
func (c *Container) ageStart() time.Time {
	started := c.firstStartedAt // not moved by restarts, so a crash-looping container stays old enough to report
	if started.IsZero() {
		started = c.startedAt
	}
	if started.IsZero() && c.cgroup != nil {
		started = c.cgroup.CreatedAt()
	}
	return started
}

func youngerThan(started, zombieAt, now time.Time, minAge time.Duration) bool {
	if started.IsZero() {
		return false
	}
	end := now
	if !zombieAt.IsZero() && zombieAt.Before(end) {
		end = zombieAt
	}
	return end.Sub(started) < minAge
}

// publishAge copies the age inputs into atomics for youngerThanMinAgeNoLock. Must be called
// with c.lock held (or before the container is shared) after startedAt, zombieAt or cgroup change.
func (c *Container) publishAge() {
	c.ageStartNano.Store(unixNano(c.ageStart()))
	c.ageZombieNano.Store(unixNano(c.zombieAt))
}

// youngerThanMinAgeNoLock is youngerThanMinAge for callers that must not take c.lock.
func (c *Container) youngerThanMinAgeNoLock(now time.Time) bool {
	if minContainerAge() <= 0 {
		return false
	}
	return youngerThan(fromUnixNano(c.ageStartNano.Load()), fromUnixNano(c.ageZombieNano.Load()), now, minContainerAge())
}

func unixNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromUnixNano(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

func minContainerAge() time.Duration {
	if flags.MinContainerAge == nil {
		return 0
	}
	return *flags.MinContainerAge
}

// minAgeGatesLogsAndTraces reports whether --min-container-age-applies-to=all.
func minAgeGatesLogsAndTraces() bool {
	return flags.MinContainerAgeAppliesTo != nil && *flags.MinContainerAgeAppliesTo == "all" && minContainerAge() > 0
}

// logEmitter wraps the OTLP log emitter so that, with --min-container-age-applies-to=all,
// lines from containers younger than --min-container-age are not exported. The callback runs
// with the log parser's lock held, and Collect holds c.lock while reading the parser's
// counters, so it must never take c.lock: it reads the age from atomics instead.
func (c *Container) logEmitter(containerId string) logparser.OnMsgCallbackF {
	emit := logs.OtelLogEmitter(containerId)
	if emit == nil || !minAgeGatesLogsAndTraces() {
		return emit
	}
	var mature atomic.Bool
	return func(ts time.Time, level logparser.Level, patternHash string, msg string) {
		if !mature.Load() {
			if c.youngerThanMinAgeNoLock(time.Now()) {
				return
			}
			mature.Store(true)
		}
		emit(ts, level, patternHash, msg)
	}
}

func (c *Container) Collect(ch chan<- prometheus.Metric) {
	c.registry.updateStatsFromEbpfMapsIfNecessary()

	c.lock.Lock()
	defer c.lock.Unlock()

	if c.youngerThanMinAge(time.Now()) {
		return
	}

	if c.reportsInfoLocked() {
		ch <- containerInfoMetric(c.metadata)
	}

	ch <- counter(metrics.Restarts, float64(c.restarts))

	pf := c.processFlags()
	if c.l7Disabled(pf) {
		ch <- gauge(metrics.L7Disabled, 1)
		// Switched off with no L7 event since: drop series from before the switch.
		c.l7Stats = L7Stats{}
	}
	if pf.LogMonitoringDisabled && len(c.logParsers) > 0 {
		// The parsers started with the container, before its processes' switches were known.
		c.stopLogParsers()
	}

	if c.oomKills > 0 {
		ch <- counter(metrics.OOMKills, float64(c.oomKills))
	}

	if flags.Telemetry.ContainerResourceMetrics {
		c.collectResourceMetrics(ch)
	}

	c.collectNonResourceMetrics(ch)
}

// collectResourceMetrics exports container CPU, memory, throttling, pressure, disk and GPU
// usage (CONTAINER_RESOURCE_METRICS_ENABLED). Must be called with c.lock held.
func (c *Container) collectResourceMetrics(ch chan<- prometheus.Metric) {
	since := c.countersStartLocked()
	if cpu := c.cgroup.CpuStat(); cpu != nil {
		if cpu.LimitCores > 0 {
			ch <- gauge(metrics.CPULimit, cpu.LimitCores)
		}
		ch <- counterSince(metrics.CPUUsage, cpu.UsageSeconds, since)
		ch <- counterSince(metrics.ThrottledTime, cpu.ThrottledTimeSeconds, since)
	}

	if taskstatsClient != nil {
		c.updateDelays()
		ch <- counterSince(metrics.CPUDelay, float64(c.delays.cpu)/float64(time.Second), since)
		ch <- counterSince(metrics.DiskDelay, float64(c.delays.disk)/float64(time.Second), since)
	}

	if s := c.cgroup.MemoryStat(); s != nil {
		ch <- gauge(metrics.MemoryRss, float64(s.RSS))
		ch <- gauge(metrics.MemoryCache, float64(s.Cache))
		if s.Limit > 0 {
			ch <- gauge(metrics.MemoryLimit, float64(s.Limit))
		}
	}

	if psi := c.cgroup.PSI(); psi != nil {
		ch <- counterSince(metrics.PsiCPU, psi.CPUSecondsSome, since, "some")
		ch <- counterSince(metrics.PsiCPU, psi.CPUSecondsFull, since, "full")
		ch <- counterSince(metrics.PsiMemory, psi.MemorySecondsSome, since, "some")
		ch <- counterSince(metrics.PsiMemory, psi.MemorySecondsFull, since, "full")
		ch <- counterSince(metrics.PsiIO, psi.IOSecondsSome, since, "some")
		ch <- counterSince(metrics.PsiIO, psi.IOSecondsFull, since, "full")
	}

	if disks, err := node.GetDisks(); err == nil {
		ioStat := c.cgroup.IOStat()
		for majorMinor, mounts := range c.getMounts() {
			var device string
			if dev := disks.GetParentBlockDevice(majorMinor); dev != nil {
				device = dev.Name
			}
			for mountPoint, fsStat := range mounts {
				dls := []string{mountPoint, device, c.metadata.volumes[mountPoint]}
				ch <- gauge(metrics.DiskSize, float64(fsStat.CapacityBytes), dls...)
				ch <- gauge(metrics.DiskUsed, float64(fsStat.UsedBytes), dls...)
				ch <- gauge(metrics.DiskReserved, float64(fsStat.ReservedBytes), dls...)
				if ioStat != nil {
					if io, ok := ioStat[majorMinor]; ok {
						ch <- counter(metrics.DiskReadOps, float64(io.ReadOps), dls...)
						ch <- counter(metrics.DiskReadBytes, float64(io.ReadBytes), dls...)
						ch <- counter(metrics.DiskWriteOps, float64(io.WriteOps), dls...)
						ch <- counter(metrics.DiskWriteBytes, float64(io.WrittenBytes), dls...)
					}
				}
			}
		}
	}

	c.collectGpuUsage(ch)
}

// collectNonResourceMetrics exports network, L7, logs, runtime and application metrics,
// which do not depend on CONTAINER_RESOURCE_METRICS_ENABLED. Must be called with c.lock held.
func (c *Container) collectNonResourceMetrics(ch chan<- prometheus.Metric) {
	for addr, open := range c.getListens() {
		ch <- gauge(metrics.NetListenInfo, float64(open), addr.String(), "")
	}
	for proxy, addrs := range c.getProxiedListens() {
		for addr := range addrs {
			ch <- gauge(metrics.NetListenInfo, 1, addr.String(), proxy)
		}
	}

	for d, stats := range c.connectionStats {
		ch <- counter(metrics.NetConnectionsSuccessful, float64(stats.Count), d.DestinationLabelValue(), d.ActualDestinationLabelValue())
		ch <- counter(metrics.NetConnectionsTotalTime, stats.TotalTime.Seconds(), d.DestinationLabelValue(), d.ActualDestinationLabelValue())
		if stats.Retransmissions > 0 {
			ch <- counter(metrics.NetRetransmits, float64(stats.Retransmissions), d.DestinationLabelValue(), d.ActualDestinationLabelValue())
		}
		ch <- counter(metrics.NetBytesSent, float64(stats.BytesSent), d.DestinationLabelValue(), d.ActualDestinationLabelValue())
		ch <- counter(metrics.NetBytesReceived, float64(stats.BytesReceived), d.DestinationLabelValue(), d.ActualDestinationLabelValue())
	}
	for dst, count := range c.failedConnectionAttempts {
		ch <- counter(metrics.NetConnectionsFailed, float64(count), dst.String())
	}

	connections := map[common.DestinationKey]int{}
	for _, conn := range c.activeConnections {
		if !conn.Closed.IsZero() {
			continue
		}
		connections[conn.DestinationKey.ForMetrics()]++
	}
	for d, count := range connections {
		ch <- gauge(metrics.NetConnectionsActive, float64(count), d.DestinationLabelValue(), d.ActualDestinationLabelValue())
	}

	for source, p := range c.logParsers {
		if !flags.Telemetry.LogParsing {
			break
		}
		for _, c := range p.parser.GetCounters() {
			ch <- counter(metrics.LogMessages, float64(c.Messages), source, c.Level.String(), c.Hash, common.TruncateUtf8(c.Sample, *flags.MaxLabelLength))
		}
	}

	appTypes := map[string]struct{}{}
	seenJvms := map[string]bool{}
	seenDotNetApps := map[string]bool{}
	pids := maps.Keys(c.processes)
	sort.Slice(pids, func(i, j int) bool {
		return pids[i] < pids[j]
	})

	for _, pid := range pids {
		process := c.processes[pid]
		cmdline := proc.GetCmdline(pid)
		if len(cmdline) == 0 {
			continue
		}
		if appType := guessApplicationTypeByCmdline(cmdline); appType != "" {
			appTypes[appType] = struct{}{}
		} else {
			if exe, err := os.Readlink(proc.Path(pid, "exe")); err == nil {
				if appType = guessApplicationTypeByExe(exe); appType != "" {
					appTypes[appType] = struct{}{}
				}
			}
		}
		if process.isGolangApp {
			appTypes["golang"] = struct{}{}
		}
		switch {
		case proc.IsJvm(cmdline):
			jvm, jMetrics := jvmMetrics(pid)
			if len(jMetrics) > 0 && !seenJvms[jvm] {
				seenJvms[jvm] = true
				for _, m := range jMetrics {
					ch <- m
				}
			}
		case process.dotNetMonitor != nil:
			appTypes["dotnet"] = struct{}{}
			appName := process.dotNetMonitor.AppName()
			if !seenDotNetApps[appName] {
				seenDotNetApps[appName] = true
				process.dotNetMonitor.Collect(ch)
			}
		}

	}

	for appType := range appTypes {
		ch <- gauge(metrics.ApplicationType, 1, appType)
	}
	if c.pythonStats != nil {
		ch <- counter(metrics.PythonThreadLockWaitTime, c.pythonStats.ThreadLockWaitTime.Seconds())
	}
	if c.nodejsStats != nil {
		ch <- counter(metrics.NodejsEventLoopBlockedTime, c.nodejsStats.EventLoopBlockedTime.Seconds())
	}

	if c.dnsStats.Requests != nil {
		c.dnsStats.Requests.Collect(ch)
	}
	if c.dnsStats.Latency != nil {
		c.dnsStats.Latency.Collect(ch)
	}
	c.l7Stats.collect(ch)

	if !*flags.DisablePinger {
		for ip, rtt := range c.ping() {
			ch <- gauge(metrics.NetLatency, rtt, ip.String())
		}
	}
}

// collectGpuUsage aggregates per-process GPU samples into per-GPU container usage.
// Must be called with c.lock held.
func (c *Container) collectGpuUsage(ch chan<- prometheus.Metric) {
	for _, usage := range c.gpuStats {
		usage.Reset()
	}
	for _, process := range c.processes {
		usage := process.getGPUUsage()
		for uuid, u := range usage {
			tu := c.gpuStats[uuid]
			if tu == nil {
				tu = &GpuUsage{}
				c.gpuStats[uuid] = tu
			}
			tu.GPU += u.GPU
			tu.Memory += u.Memory
		}
	}
	for uuid, usage := range c.gpuStats {
		ch <- gauge(metrics.GpuUsagePercent, usage.GPU, uuid)
		ch <- gauge(metrics.GpuMemoryUsagePercent, usage.Memory, uuid)
	}
}

func (c *Container) onProcessStart(pid uint32) *Process {
	c.lock.Lock()
	defer c.lock.Unlock()
	return c.startProcessLocked(pid, false)
}

// ensureProcess registers pid unless it already is, taking its start time from /proc when
// taskstats can't read it: the event loop calls it for a listen's owner, which must be
// registered for the listen to be reported.
func (c *Container) ensureProcess(pid uint32) *Process {
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.processes[pid] != nil {
		return nil
	}
	return c.startProcessLocked(pid, true)
}

// startProcessLocked registers pid and returns it, or nil when it is already registered
// (a duplicate start event) or can't be read.
func (c *Container) startProcessLocked(pid uint32, allowFallback bool) *Process {
	defer c.publishAge() // runs before the caller's Unlock
	startedAt, result, ok := processStartTime(pid, allowFallback)
	if !ok {
		agentMetrics.processRegistrations.WithLabelValues(result).Inc()
		return nil
	}
	if old := c.processes[pid]; old != nil {
		if d := old.StartedAt.Sub(startedAt); d > -sameProcessStartSlack && d < sameProcessStartSlack {
			return nil
		}
		old.Close() // the pid was reused
	}
	p := newProcessFn(pid, startedAt, c.registry)
	if p == nil {
		return nil
	}
	c.zombieAt = time.Time{}
	c.processes[pid] = p
	agentMetrics.processRegistrations.WithLabelValues(result).Inc()
	if c.updateStartedAtLocked(startedAt) {
		c.scheduleMetadataRefreshLocked()
	}
	return p
}

// Restart re-inspections wait metadataRefreshDelay for the runtime to settle, at most
// len(metadataRefreshSlots) of them at a time.
var (
	metadataRefreshDelay = 5 * time.Second
	metadataRefreshSlots = make(chan struct{}, 4)
)

// scheduleMetadataRefreshLocked re-inspects a restarted Docker container in the background: a
// restart can publish its ports on new host ports, which the metadata from its creation lacks.
func (c *Container) scheduleMetadataRefreshLocked() {
	if c.cgroup == nil || c.cgroup.ContainerType != cgroup.ContainerTypeDocker || c.cgroup.ContainerId == "" {
		return
	}
	if c.metadataRefreshInFlight {
		agentMetrics.dockerMetadataRefreshes.WithLabelValues(refreshSkipped).Inc()
		return
	}
	c.metadataRefreshInFlight = true
	go c.refreshMetadata(c.cgroup.Id, c.cgroup.ContainerId, metadataRefreshDelay, dockerdInspectFn)
}

func (c *Container) refreshMetadata(cgroupID, dockerID string, delay time.Duration,
	inspect func(string) (*ContainerMetadata, error)) {
	select {
	case <-c.done:
		return
	case <-time.After(delay):
	}
	metadataRefreshSlots <- struct{}{}
	md, err := inspect(dockerID)
	<-metadataRefreshSlots

	c.lock.Lock()
	defer c.lock.Unlock()
	c.metadataRefreshInFlight = false
	if err != nil {
		agentMetrics.dockerMetadataRefreshes.WithLabelValues(refreshError).Inc()
		klog.Warningf("failed to re-inspect restarted container %s: %s", c.id, err)
		return
	}
	select {
	case <-c.done:
		return
	default:
	}
	if c.cgroup.Id != cgroupID {
		agentMetrics.dockerMetadataRefreshes.WithLabelValues(refreshSkipped).Inc()
		return
	}
	// Only what a restart changes: swapping the whole metadata would restart the log tail.
	c.metadata.hostListens = md.hostListens
	c.metadata.networks = md.networks
	agentMetrics.dockerMetadataRefreshes.WithLabelValues(refreshOK).Inc()
}

// sameProcessStartSlack is how far apart two start times of one pid may be and still be the
// same process: taskstats and /proc round them differently. A pid reused within it in the same
// container, its exit unseen, is taken for the old process; that is rare enough to accept.
const sameProcessStartSlack = 2 * time.Second

// processStartTime is when pid started, and the registration result it stands for.
func processStartTime(pid uint32, allowFallback bool) (time.Time, string, bool) {
	stats, err := taskstatsPIDFn(pid)
	if err == nil {
		return stats.BeginTime, registrationOK, true
	}
	if !allowFallback {
		return time.Time{}, registrationTaskstatsFailed, false
	}
	startedAt, err := procStartTimeFn(pid)
	if err != nil {
		return time.Time{}, registrationGone, false
	}
	return startedAt, registrationTaskstatsFallback, true
}

// updateStartedAtLocked moves the container's start to its oldest process; a later oldest
// process means the container restarted.
func (c *Container) updateStartedAtLocked(begin time.Time) (restarted bool) {
	if c.startedAt.IsZero() {
		c.startedAt, c.firstStartedAt = begin, begin
		return false
	}
	min := begin
	for _, p := range c.processes {
		if p.StartedAt.Before(min) {
			min = p.StartedAt
		}
	}
	if min.After(c.startedAt) {
		c.restarts++
		c.startedAt = min
		return true
	}
	return false
}

func (c *Container) onProcessExit(pid uint32, oomKill bool) {
	c.lock.Lock()
	defer c.lock.Unlock()
	if p := c.processes[pid]; p != nil {
		p.Close()
	}
	delete(c.processes, pid)
	if c.ownsOpenListenLocked(pid) {
		c.requestListenResync()
	}
	if len(c.processes) == 0 {
		c.zombieAt = time.Now()
		c.publishAge()
	}
	delete(c.delaysByPid, pid)
	if oomKill {
		c.oomKills++
	}
}

// listenResyncDelay lets the processes a listen's owner leaves behind settle before the resync.
var listenResyncDelay = 5 * time.Second

// listenResyncMinInterval is the least time between two listen resyncs of one container. A
// resync reads the container's sockets and its processes' fds, and neither a listen handed
// over again and again nor a process that listens and exits in a loop may keep it rescanning.
const listenResyncMinInterval = 30 * time.Second

// listenResyncLimiter caps the listen resyncs of all containers together: a listen of an
// unknown pid resyncs every container that just started a process. A resync it holds back is
// tried again after listenResyncRetry, not dropped, as gc would only find its listen minutes later.
var listenResyncLimiter = rate.NewLimiter(rate.Every(time.Second), 10)

const listenResyncRetry = time.Second

// listenResyncPacer spaces out the listen resyncs of one container; only its goroutine uses it.
type listenResyncPacer struct {
	limiter *rate.Limiter // node-wide
	last    time.Time     // when the last resync ran
}

// wait is how long after now a resync asked for at now runs.
func (p *listenResyncPacer) wait(now time.Time) time.Duration {
	if d := p.last.Add(listenResyncMinInterval).Sub(now); d > listenResyncDelay {
		return d
	}
	return listenResyncDelay
}

// admit reports whether a due resync may run at now under the node-wide limit, and notes when it ran.
func (p *listenResyncPacer) admit(now time.Time) bool {
	if !p.limiter.AllowN(now, 1) {
		agentMetrics.listenResyncs.WithLabelValues(resyncThrottled).Inc()
		return false
	}
	agentMetrics.listenResyncs.WithLabelValues(resyncRun).Inc()
	p.last = now
	return true
}

// requestListenResync asks the container goroutine to revalidate the listens soon; it never blocks.
func (c *Container) requestListenResync() {
	select {
	case c.listenResyncCh <- struct{}{}:
	default:
	}
}

func (c *Container) ownsOpenListenLocked(pid uint32) bool {
	for _, byPid := range c.listens {
		if details := byPid[pid]; details != nil && details.ClosedAt.IsZero() {
			return true
		}
	}
	return false
}

func (c *Container) onFileOpen(pid uint32, fd uint64, mnt uint64, log bool) {
	if mnt > 0 && !log {
		c.lock.Lock()
		_, ok := c.seenMounts[mnt]
		c.lock.Unlock()
		if ok {
			return
		}
	}
	mntId, logPath := resolveFd(pid, fd)
	func() {
		if mntId == "" {
			return
		}
		c.lock.Lock()
		if mnt > 0 {
			c.seenMounts[mnt] = struct{}{}
		}
		_, ok := c.mounts[mntId]
		c.lock.Unlock()
		if ok {
			return
		}
		byMountId := proc.GetMountInfo(pid)
		if byMountId == nil {
			return
		}
		if mi, ok := byMountId[mntId]; ok {
			c.lock.Lock()
			c.mounts[mntId] = mi
			c.lock.Unlock()
		}
	}()
	if logPath != "" {
		c.lock.Lock()
		c.runLogParser(logPath)
		c.lock.Unlock()
	}
}

func (c *Container) onListenOpen(pid uint32, addr netaddr.IPPort, safe bool) {
	klog.Infof("TCP listen open pid=%d id=%s addr=%s", pid, c.id, addr)
	if common.PortFilter.ShouldBeSkipped(addr.Port()) {
		return
	}
	if !safe {
		c.lock.Lock()
		defer c.lock.Unlock()
	}
	if _, ok := c.listens[addr]; !ok {
		c.listens[addr] = map[uint32]*ListenDetails{}
	}
	details := &ListenDetails{}
	c.listens[addr][pid] = details

	if addr.IP().IsUnspecified() {
		ns, err := proc.GetNetNs(pid)
		if err != nil {
			if !common.IsNotExist(err) {
				klog.Warningln(err)
			}
			return
		}
		defer ns.Close()
		ips, err := proc.GetNsIps(ns)
		if err != nil {
			klog.Warningln(err)
			return
		}
		klog.Infof("got IPs %s for %s", ips, ns.UniqueId())
		details.NsIPs = ips
	}
}

func (c *Container) onListenClose(pid uint32, addr netaddr.IPPort) {
	klog.Infof("TCP listen close pid=%d id=%s addr=%s", pid, c.id, addr)
	c.lock.Lock()
	defer c.lock.Unlock()
	if _, byAddr := c.listens[addr]; byAddr {
		if _, byPid := c.listens[addr][pid]; byPid {
			if details := c.listens[addr][pid]; details != nil {
				details.ClosedAt = time.Now()
			}
		}
	}
}

func (c *Container) onConnectionOpen(pid uint32, fd uint64, src, dst, actualDst netaddr.IPPort, timestamp uint64, failed bool, duration time.Duration) {
	if common.PortFilter.ShouldBeSkipped(dst.Port()) {
		c.markIgnored(pid, fd, timestamp, failed)
		return
	}
	p := c.processes[pid]
	if p == nil {
		c.markIgnored(pid, fd, timestamp, failed)
		return
	}
	if dst.IP().IsLoopback() && !p.isHostNs() {
		c.markIgnored(pid, fd, timestamp, failed)
		return
	}
	if actualDst.Port() == 0 {
		if a := lookupCiliumConntrackTable(src, dst); a != nil {
			actualDst = *a
		} else {
			actualDst = dst
		}
	}
	if actualDst.IP().IsLoopback() && !p.isHostNs() {
		c.markIgnored(pid, fd, timestamp, failed)
		return
	}
	if common.ConnectionFilter.ShouldBeSkipped(dst.IP(), actualDst.IP()) {
		c.markIgnored(pid, fd, timestamp, failed)
		return
	}
	key := common.NewDestinationKey(dst, actualDst, c.registry.getDomain(dst.IP()))
	c.lock.Lock()
	defer c.lock.Unlock()
	if h := key.FQDNHint(); h != "" && !c.dnsHostAllowed(h) {
		key = key.WithoutFQDNHint()
	}
	mk := key.ForMetrics()
	if failed {
		c.failedConnectionAttempts[mk.Destination()]++
	} else {
		stats := c.connectionStats[mk]
		if stats == nil {
			stats = &ConnectionStats{}
			c.connectionStats[mk] = stats
		}
		stats.Count++
		stats.TotalTime += duration
		connection := &ActiveConnection{
			DestinationKey: key,
			Pid:            pid,
			Fd:             fd,
			Timestamp:      timestamp,
		}
		c.activeConnections[ConnectionKey{src: src, dst: dst}] = connection
		k := PidFd{Pid: pid, Fd: fd}
		prev := c.connectionsByPidFd[k]
		if prev != nil {
			if prev.Closed.IsZero() {
				prev.Closed = time.Now()
			}
			if prev.Timestamp != 0 && prev.Timestamp != timestamp {
				c.replacedConnections[pidFdTs{Pid: pid, Fd: fd, Ts: prev.Timestamp}] = prev
			}
		}
		c.connectionsByPidFd[k] = connection
		c.replayPendingL7(pidFdTs{Pid: pid, Fd: fd, Ts: timestamp}, connection)
	}
	c.recordAttempt(key, mk, time.Now())
}

// recordAttempt notes a connection attempt on the raw and on the label destination.
// c.lock must be held.
func (c *Container) recordAttempt(key, mk common.DestinationKey, now time.Time) {
	if c.lastConnectionAttempts == nil {
		c.lastConnectionAttempts = map[common.HostPort]time.Time{}
	}
	if c.lastMetricAttempts == nil {
		c.lastMetricAttempts = map[common.HostPort]time.Time{}
	}
	c.lastConnectionAttempts[key.Destination()] = now
	c.lastMetricAttempts[mk.Destination()] = now
}

// dnsHostAllowed reports whether host may label a merged public destination in mode fqdn:
// this container resolved it itself. dnsHosts only holds names admitted to the container's
// DNS domain set, so it is capped by DNS_MAX_DOMAINS_PER_CONTAINER. c.lock must be held.
func (c *Container) dnsHostAllowed(host string) bool {
	_, ok := c.dnsHosts[strings.ToLower(host)]
	return ok
}

// lookupConnection returns the connection identified by pid, fd and the kernel connection
// timestamp: the current connection on pid/fd if its timestamp matches (or timestamp is 0),
// otherwise a connection that was replaced on that pid/fd. c.lock must be held.
func (c *Container) lookupConnection(pid uint32, fd uint64, timestamp uint64) *ActiveConnection {
	conn := c.connectionsByPidFd[PidFd{Pid: pid, Fd: fd}]
	if conn != nil && (timestamp == 0 || conn.Timestamp == timestamp) {
		return conn
	}
	if timestamp == 0 {
		return nil
	}
	return c.replacedConnections[pidFdTs{Pid: pid, Fd: fd, Ts: timestamp}]
}

// markIgnored records a connection that is deliberately not tracked and drops any of its
// L7 events that arrived before the open event.
func (c *Container) markIgnored(pid uint32, fd uint64, timestamp uint64, failed bool) {
	if failed || timestamp == 0 {
		return
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	k := pidFdTs{Pid: pid, Fd: fd, Ts: timestamp}
	if p := c.pendingL7[k]; p != nil {
		delete(c.pendingL7, k)
		c.pendingL7Count -= len(p.requests)
		diag.L7EventsMatched.WithLabelValues("ignored").Add(float64(len(p.requests)))
	}
	if c.ignoredConnections == nil {
		c.ignoredConnections = map[pidFdTs]*ignoredConnection{}
	}
	if len(c.ignoredConnections) >= maxIgnoredConnsPerContainer {
		return
	}
	c.ignoredConnections[k] = &ignoredConnection{}
}

// expireIgnoredConnections removes ignored connections closed more than
// ignoredConnectionTTL ago, and those of processes that are gone. c.lock must be held.
func (c *Container) expireIgnoredConnections(now time.Time) {
	for k, ic := range c.ignoredConnections {
		if (!ic.closed.IsZero() && now.Sub(ic.closed) > ignoredConnectionTTL) || c.processes[k.Pid] == nil {
			delete(c.ignoredConnections, k)
		}
	}
}

func (c *Container) onConnectionClose(e ebpftracer.Event) {
	c.lock.Lock()
	conn := c.lookupConnection(e.Pid, e.Fd, e.Timestamp)
	if ic := c.ignoredConnections[pidFdTs{Pid: e.Pid, Fd: e.Fd, Ts: e.Timestamp}]; ic != nil && ic.closed.IsZero() {
		ic.closed = time.Now()
	}
	c.lock.Unlock()
	if conn != nil {
		if conn.Closed.IsZero() {
			if e.TrafficStats != nil {
				c.lock.Lock()
				c.updateConnectionTrafficStats(conn, e.TrafficStats.BytesSent, e.TrafficStats.BytesReceived)
				c.lock.Unlock()
			}
			conn.Closed = time.Now()
		}
	}
}

func (c *Container) updateTrafficStats(u *TrafficStatsUpdate) {
	if u == nil {
		return
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	c.updateConnectionTrafficStats(c.connectionsByPidFd[PidFd{Pid: u.Pid, Fd: u.FD}], u.BytesSent, u.BytesReceived)
}

func (c *Container) updateConnectionTrafficStats(ac *ActiveConnection, sent, received uint64) {
	if ac == nil {
		return
	}
	mk := ac.DestinationKey.ForMetrics()
	stats := c.connectionStats[mk]
	if stats == nil {
		stats = &ConnectionStats{}
		c.connectionStats[mk] = stats
	}
	if sent > ac.BytesSent {
		stats.BytesSent += sent - ac.BytesSent
	}
	if received > ac.BytesReceived {
		stats.BytesReceived += received - ac.BytesReceived
	}
	ac.BytesSent = sent
	ac.BytesReceived = received
}

func (c *Container) onDNSRequest(r *l7.RequestData) map[netaddr.IP]*common.Domain {
	status := r.Status.DNS()
	if status == "" {
		return nil
	}
	t, fqdn, ips := l7.ParseDns(r.Payload)
	if t == "" {
		return nil
	}
	fqdn = common.NormalizeFQDN(fqdn, t)

	// To reduce the number of metrics, we ignore AAAA requests with empty results,
	// as they are typically performed simultaneously with A requests and do not add
	// any additional latency to the application.
	if t == "TypeAAAA" && r.Status == 0 && len(ips) == 0 {
		return nil
	}

	if c.dnsStats.Requests == nil {
		dnsReq := L7Requests[l7.ProtocolDNS]
		c.dnsStats.Requests = prometheus.NewCounterVec(
			prometheus.CounterOpts{Name: dnsReq.Name, Help: dnsReq.Help},
			[]string{"request_type", "domain", "status"},
		)
	}
	label := c.dnsDomainLabel(fqdn)
	if m, _ := c.dnsStats.Requests.GetMetricWithLabelValues(t, label, status); m != nil {
		m.Inc()
	}
	if r.Duration != 0 {
		if c.dnsStats.Latency == nil {
			dnsLatency := L7Latency[l7.ProtocolDNS]
			c.dnsStats.Latency = prometheus.NewHistogram(prometheus.HistogramOpts{Name: dnsLatency.Name, Help: dnsLatency.Help, Buckets: common.L7LatencyBuckets})
		}
		c.dnsStats.Latency.Observe(r.Duration.Seconds())
	}
	ip2fqdn := map[netaddr.IP]*common.Domain{}
	// The names come from the network: never keep one that is not a plain hostname (it ends
	// up in label values, where invalid UTF-8 panics at scrape and ':' breaks "host:port").
	if !common.IsValidHostname(fqdn) {
		return ip2fqdn
	}
	// dnsHosts only serves mode fqdn; the name itself keeps its case, so ip_to_fqdn and
	// hostname destinations are unchanged in mode ip.
	if label == fqdn && common.PublicDestinationMode == common.PublicDestinationFQDN {
		if c.dnsHosts == nil {
			c.dnsHosts = map[string]struct{}{}
		}
		c.dnsHosts[strings.ToLower(fqdn)] = struct{}{}
	}
	// Sinkholes answer 0.0.0.0 (or ::) for blocked names; naming every unspecified
	// destination after one blocked domain would be wrong.
	var valid []netaddr.IP
	for _, ip := range ips {
		if !ip.IsUnspecified() {
			valid = append(valid, ip)
		}
	}
	if len(valid) > 0 {
		d := common.NewDomain(fqdn, valid)
		for _, ip := range valid {
			ip2fqdn[ip] = d
		}
	}
	return ip2fqdn
}

// dnsDomainLabel returns fqdn, or DNSOverflowDomain once the container has used up its
// DNS_MAX_DOMAINS_PER_CONTAINER distinct domains. Domains already seen keep their own series.
// Must be called with c.lock held.
func (c *Container) dnsDomainLabel(fqdn string) string {
	if c.dnsDomains == nil {
		c.dnsDomains = map[string]struct{}{}
	}
	if _, ok := c.dnsDomains[fqdn]; ok {
		return fqdn
	}
	max := common.DNSMaxDomainsPerContainer
	if max > 0 && len(c.dnsDomains) >= max {
		if !c.dnsOverflowLogged {
			c.dnsOverflowLogged = true
			klog.Warningf("container %s: more than %d distinct DNS domains, counting new ones as domain=%q", c.id, max, common.DNSOverflowDomain)
		}
		return common.DNSOverflowDomain
	}
	c.dnsDomains[fqdn] = struct{}{}
	return fqdn
}

func (c *Container) onL7Request(pid uint32, fd uint64, timestamp uint64, r *l7.RequestData) map[netaddr.IP]*common.Domain {
	c.lock.Lock()
	defer c.lock.Unlock()

	if r.Protocol == l7.ProtocolDNS {
		return c.onDNSRequest(r)
	}

	conn := c.lookupConnection(pid, fd, timestamp)
	if conn == nil {
		k := pidFdTs{Pid: pid, Fd: fd, Ts: timestamp}
		if c.ignoredConnections[k] != nil {
			diag.L7EventsMatched.WithLabelValues("ignored").Inc()
			return nil
		}
		c.deferL7(k, r)
		return nil
	}
	if timestamp != 0 && conn != c.connectionsByPidFd[PidFd{Pid: pid, Fd: fd}] {
		diag.L7EventsMatched.WithLabelValues("matched_replaced").Inc()
	} else {
		diag.L7EventsMatched.WithLabelValues("current").Inc()
	}
	c.observeL7(conn, r)
	return nil
}

// deferL7 keeps an L7 event whose connection is not known yet. Connection events and L7
// events are read from different perf buffers (10 ms vs 100 ms read deadline), so for a
// short-lived connection the L7 event can be processed before the connection's open
// event. The event is replayed by onConnectionOpen, or dropped after pendingL7TTL.
// c.lock must be held.
func (c *Container) deferL7(k pidFdTs, r *l7.RequestData) {
	if now := time.Now(); now.Sub(c.pendingL7Expired) > time.Second {
		c.pendingL7Expired = now
		c.expirePendingL7(now)
		c.expireIgnoredConnections(now)
	}
	if k.Ts == 0 || c.pendingL7Count >= maxPendingL7PerContainer {
		diag.L7EventsMatched.WithLabelValues("unmatched").Inc()
		return
	}
	if c.pendingL7 == nil {
		c.pendingL7 = map[pidFdTs]*pendingL7Events{}
	}
	p := c.pendingL7[k]
	if p == nil {
		p = &pendingL7Events{added: time.Now()}
		c.pendingL7[k] = p
	}
	p.requests = append(p.requests, r)
	c.pendingL7Count++
}

// replayPendingL7 processes L7 events that arrived before conn's open event. c.lock must be held.
func (c *Container) replayPendingL7(k pidFdTs, conn *ActiveConnection) {
	p := c.pendingL7[k]
	if p == nil {
		return
	}
	delete(c.pendingL7, k)
	c.pendingL7Count -= len(p.requests)
	for _, r := range p.requests {
		diag.L7EventsMatched.WithLabelValues("matched_deferred").Inc()
		c.observeL7(conn, r)
	}
}

// expirePendingL7 drops deferred L7 events whose connection never showed up. c.lock must be held.
func (c *Container) expirePendingL7(now time.Time) {
	for k, p := range c.pendingL7 {
		if now.Sub(p.added) > pendingL7TTL {
			delete(c.pendingL7, k)
			c.pendingL7Count -= len(p.requests)
			diag.L7EventsMatched.WithLabelValues("unmatched").Add(float64(len(p.requests)))
		}
	}
}

// processFlags ORs the CODEXRAY_* switches of the container's processes: a
// switch set on any of them applies to the container. c.lock must be held.
func (c *Container) processFlags() proc.Flags {
	var f proc.Flags
	for _, p := range c.processes {
		pf := p.flags()
		f.EbpfL7Disabled = f.EbpfL7Disabled || pf.EbpfL7Disabled
		f.EbpfTracesDisabled = f.EbpfTracesDisabled || pf.EbpfTracesDisabled
		f.EbpfProfilingDisabled = f.EbpfProfilingDisabled || pf.EbpfProfilingDisabled
		f.LogMonitoringDisabled = f.LogMonitoringDisabled || pf.LogMonitoringDisabled
	}
	return f
}

// l7Disabled reports whether eBPF L7 is off for the container: by
// --l7-disabled-containers, or by CODEXRAY_EBPF_L7=disabled on any of its processes.
// c.lock must be held.
func (c *Container) l7Disabled(f proc.Flags) bool {
	return c.l7DisabledByConfig || f.EbpfL7Disabled
}

// observeL7 records metrics and traces for an L7 event on conn. c.lock must be held.
func (c *Container) observeL7(conn *ActiveConnection, r *l7.RequestData) {
	pf := c.processFlags()
	if c.l7Disabled(pf) {
		// The app reports its calls through OpenTelemetry. L7 is recorded on the calling
		// side, so this drops only the container's outgoing calls; callers still record
		// their calls into it, and TCP metrics (service-map edges) are unaffected.
		if len(c.l7Stats) > 0 {
			c.l7Stats = L7Stats{} // stop exporting series from before the switch
		}
		return
	}
	var stats *L7Metrics // nil-safe: observe is a no-op when L7 metrics are disabled
	if flags.Telemetry.L7Metrics {
		stats = c.l7Stats.get(r.Protocol, conn.DestinationKey.ForMetrics())
	}

	ebpfTracesDisabled := pf.EbpfTracesDisabled || !flags.Telemetry.L7Traces ||
		(minAgeGatesLogsAndTraces() && c.youngerThanMinAge(time.Now()))
	var trace *tracing.Trace
	if !ebpfTracesDisabled {
		trace = c.tracer.NewTrace(conn.DestinationKey.ActualDestinationIfKnown())
	}
	switch r.Protocol {
	case l7.ProtocolHTTP:
		method, path := l7.ParseHttp(r.Payload)
		if !common.HttpFilter.ShouldBeSkipped(path) {
			stats.observe(r.Status.Http(), "", r.Duration)
			trace.HttpRequest(method, path, r.Status, r.Duration)
		}
	case l7.ProtocolHTTP2:
		if conn.http2Parser == nil {
			conn.http2Parser = l7.NewHttp2Parser()
		}
		requests := conn.http2Parser.Parse(r.Method, r.Payload, uint64(r.Duration))
		for _, req := range requests {
			if !common.HttpFilter.ShouldBeSkipped(req.Path) {
				status := req.Status.Http()
				if req.GrpcStatus >= 0 {
					status = req.GrpcStatus.GRPC()
				}
				stats.observe(status, "", req.Duration)
				trace.Http2Request(req.Method, req.Path, req.Scheme, req.Status, req.GrpcStatus, req.Duration)
			}
		}
	case l7.ProtocolPostgres:
		if r.Method != l7.MethodStatementClose {
			stats.observe(r.Status.String(), "", r.Duration)
		}
		if conn.postgresParser == nil {
			conn.postgresParser = l7.NewPostgresParser()
		}
		query := conn.postgresParser.Parse(r.Payload)
		trace.PostgresQuery(query, r.Status.Error(), r.Duration)
	case l7.ProtocolMysql:
		if r.Method != l7.MethodStatementClose {
			stats.observe(r.Status.String(), "", r.Duration)
		}
		if conn.mysqlParser == nil {
			conn.mysqlParser = l7.NewMysqlParser()
		}
		query := conn.mysqlParser.Parse(r.Payload, r.StatementId)
		trace.MysqlQuery(query, r.Status.Error(), r.Duration)
	case l7.ProtocolMemcached:
		stats.observe(r.Status.String(), "", r.Duration)
		cmd, items := l7.ParseMemcached(r.Payload)
		trace.MemcachedQuery(cmd, items, r.Status.Error(), r.Duration)
	case l7.ProtocolRedis:
		stats.observe(r.Status.String(), "", r.Duration)
		cmd, args := l7.ParseRedis(r.Payload)
		trace.RedisQuery(cmd, args, r.Status.Error(), r.Duration)
	case l7.ProtocolMongo:
		stats.observe(r.Status.String(), "", r.Duration)
		query := l7.ParseMongo(r.Payload)
		trace.MongoQuery(query, r.Status.Error(), r.Duration)
	case l7.ProtocolKafka, l7.ProtocolCassandra:
		stats.observe(r.Status.String(), "", r.Duration)
	case l7.ProtocolRabbitmq, l7.ProtocolNats:
		stats.observe(r.Status.String(), r.Method.String(), 0)
	case l7.ProtocolDubbo2:
		stats.observe(r.Status.String(), "", r.Duration)
	case l7.ProtocolClickhouse:
		stats.observe(r.Status.String(), "", r.Duration)
		query := l7.ParseClickhouse(r.Payload)
		trace.ClickhouseQuery(query, r.Status.Error(), r.Duration)
	case l7.ProtocolZookeeper:
		stats.observe(r.Status.Zookeeper(), "", r.Duration)
		op, arg := l7.ParseZookeeper(r.Payload)
		trace.ZookeeperRequest(op, arg, r.Status, r.Duration)
	case l7.ProtocolFoundationDB:
		stats.observe(r.Status.String(), "", r.Duration)
	}
}

func (c *Container) onRetransmission(src netaddr.IPPort, dst netaddr.IPPort) bool {
	c.lock.Lock()
	defer c.lock.Unlock()
	conn, ok := c.activeConnections[ConnectionKey{src: src, dst: dst}]
	if !ok {
		return false
	}
	mk := conn.DestinationKey.ForMetrics()
	stats := c.connectionStats[mk]
	if stats == nil {
		stats = &ConnectionStats{}
		c.connectionStats[mk] = stats
	}
	stats.Retransmissions++
	return true
}

func (c *Container) updateDelays() {
	for pid := range c.processes {
		stats, err := TaskstatsTGID(pid)
		if err != nil {
			continue
		}
		d := c.delaysByPid[pid]
		c.delays.cpu += stats.CPUDelay - d.cpu
		c.delays.disk += stats.BlockIODelay - d.disk
		d.cpu = stats.CPUDelay
		d.disk = stats.BlockIODelay
		c.delaysByPid[pid] = d
	}
}

func (c *Container) updateNodejsStats(s NodejsStatsUpdate) {
	c.lock.Lock()
	defer c.lock.Unlock()

	p := c.processes[s.Pid]
	if p == nil || p.nodejsPrevStats == nil {
		return
	}
	if delta := s.Stats.EventLoopBlockedTime - p.nodejsPrevStats.EventLoopBlockedTime; delta > 0 {
		if c.nodejsStats == nil {
			c.nodejsStats = &ebpftracer.NodejsStats{}
		}
		c.nodejsStats.EventLoopBlockedTime += delta
	}
	p.nodejsPrevStats = &s.Stats
}

func (c *Container) updatePythonStats(s PythonStatsUpdate) {
	c.lock.Lock()
	defer c.lock.Unlock()

	p := c.processes[s.Pid]
	if p == nil || p.pythonPrevStats == nil {
		return
	}
	if delta := s.Stats.ThreadLockWaitTime - p.pythonPrevStats.ThreadLockWaitTime; delta > 0 {
		if c.pythonStats == nil {
			c.pythonStats = &ebpftracer.PythonStats{}
		}
		c.pythonStats.ThreadLockWaitTime += delta
	}
	p.pythonPrevStats = &s.Stats
}

func (c *Container) getMounts() map[string]map[string]*proc.FSStat {
	if len(c.mounts) == 0 {
		return nil
	}
	res := map[string]map[string]*proc.FSStat{}
	for _, mi := range c.mounts {
		var stat *proc.FSStat
		for pid := range c.processes {
			s, err := proc.StatFS(proc.Path(pid, "root", mi.MountPoint))
			if err == nil {
				stat = &s
				break
			}
		}
		if stat == nil {
			continue
		}
		if _, ok := res[mi.MajorMinor]; !ok {
			res[mi.MajorMinor] = map[string]*proc.FSStat{}
		}
		res[mi.MajorMinor][mi.MountPoint] = stat
	}
	return res
}

func (c *Container) getListens() map[netaddr.IPPort]int {
	res := map[netaddr.IPPort]int{}
	for addr, byPid := range c.listens {
		open := 0
		isHostNs := false
		ips := map[netaddr.IP]bool{}
		for pid, details := range byPid {
			p := c.processes[pid]
			if p == nil {
				continue
			}
			if p.isHostNs() {
				isHostNs = true
			}
			if details.ClosedAt.IsZero() {
				open = 1
			}
			for _, ip := range details.NsIPs {
				ips[ip] = true
			}
		}
		if !addr.IP().IsUnspecified() {
			ips = map[netaddr.IP]bool{addr.IP(): true}
		}
		for ip := range ips {
			if ip.IsLoopback() && !isHostNs {
				continue
			}
			res[netaddr.IPPortFrom(ip, addr.Port())] = open
		}
	}
	return res
}

func (c *Container) getProxiedListens() map[string]map[netaddr.IPPort]struct{} {
	if len(c.metadata.hostListens) == 0 {
		return nil
	}

	hasUnspecified := false
	for _, addrs := range c.metadata.hostListens {
		for _, addr := range addrs {
			if addr.IP().IsUnspecified() {
				hasUnspecified = true
				break
			}
		}
	}

	var hostIps []netaddr.IP
	if hasUnspecified {
		if ns, err := proc.GetHostNetNs(); err != nil {
			klog.Warningln(err)
		} else {
			ips, err := proc.GetNsIps(ns)
			_ = ns.Close()
			if err != nil {
				klog.Warningln(err)
			} else {
				hostIps = ips
			}
		}
	}
	return expandProxiedListens(c.metadata.hostListens, hostIps)
}

// expandProxiedListens replaces each unspecified host address with the host's IPs of its family.
func expandProxiedListens(hostListens map[string][]netaddr.IPPort, hostIps []netaddr.IP) map[string]map[netaddr.IPPort]struct{} {
	res := map[string]map[netaddr.IPPort]struct{}{}
	for proxy, addrs := range hostListens {
		res[proxy] = map[netaddr.IPPort]struct{}{}
		for _, addr := range addrs {
			if addr.IP().IsUnspecified() {
				for _, ip := range hostIps {
					if addr.IP().Is4() && ip.Is4() || addr.IP().Is6() && ip.Is6() {
						res[proxy][netaddr.IPPortFrom(ip, addr.Port())] = struct{}{}
					}
				}
			} else {
				res[proxy][addr] = struct{}{}
			}
		}
	}
	return res
}

// pingCandidates returns the IPs whose latency is measured.
func (c *Container) pingCandidates() map[netaddr.IP]struct{} {
	ips := map[netaddr.IP]struct{}{}
	// Merged public destinations are not pinged: they have no series to carry the latency.
	for d := range c.connectionStats {
		if ip := d.ActualDestination().IP(); !ip.IsZero() {
			ips[ip] = struct{}{}
		}
	}
	// With L7_ACTUAL_DESTINATION=drop the stats keys carry no actual destination,
	// so take the upstream IPs from the live connections instead.
	for _, conn := range c.activeConnections {
		if conn.DestinationKey.IsMerged() {
			continue
		}
		if ip := conn.DestinationKey.ActualDestination().IP(); !ip.IsZero() {
			ips[ip] = struct{}{}
		}
	}
	for dst := range c.failedConnectionAttempts {
		// A merged failed destination is the aggregate token (0.0.0.0) or a hostname.
		if ip := dst.IP(); !ip.IsZero() && !(common.PublicDestinationMode != common.PublicDestinationIP && ip.IsUnspecified()) {
			ips[ip] = struct{}{}
		}
	}
	return ips
}

func (c *Container) ping() map[netaddr.IP]float64 {
	netNs := netns.None()
	for pid := range c.processes {
		if pid == agentPid {
			netNs = selfNetNs
			break
		}
		ns, err := proc.GetNetNs(pid)
		if err != nil {
			if !common.IsNotExist(err) {
				klog.Warningln(err)
			}
			continue
		}
		netNs = ns
		defer netNs.Close()
		break
	}
	if !netNs.IsOpen() {
		return nil
	}

	ips := c.pingCandidates()
	if len(ips) == 0 {
		return nil
	}
	targets := make([]netaddr.IP, 0, len(ips))
	for ip := range ips {
		if ip.IsLoopback() {
			continue
		}
		if !ip.Is4() { // pinger doesn't support IPv6 yet
			continue
		}
		targets = append(targets, ip)
	}
	rtt, err := pinger.Ping(netNs, selfNetNs, targets, pingTimeout)
	if err != nil {
		klog.Warningln(err)
		return nil
	}
	return rtt
}

func (c *Container) runLogParser(logPath string) {
	if !flags.Telemetry.LogPipeline() {
		return
	}

	if c.processFlags().LogMonitoringDisabled {
		klog.InfoS("skipping log monitoring due to CODEXRAY_LOG_MONITORING=disabled", "cg", c.cgroup.Id)
		return
	}

	containerId := string(c.id)

	if logPath != "" {
		if c.logParsers[logPath] != nil {
			return
		}
		ch := make(chan logparser.LogEntry)
		parser := logparser.NewParser(ch, nil, c.logEmitter(containerId), multilineCollectorTimeout)
		reader, err := logs.NewTailReader(proc.HostPath(logPath), ch)
		if err != nil {
			klog.Warningln(err)
			parser.Stop()
			return
		}
		klog.InfoS("started varlog logparser", "cg", c.cgroup.Id, "log", logPath)
		c.logParsers[logPath] = newLogParser(parser, reader.Stop)
		return
	}

	switch c.cgroup.ContainerType {
	case cgroup.ContainerTypeSystemdService:
		ch := make(chan logparser.LogEntry)
		if err := JournaldSubscribe(c.cgroup, ch); err != nil {
			// The startup report already says why the journal can't be read; repeating it for every unit is noise.
			if errors.Is(err, errJournaldNotInitialized) {
				klog.V(1).Infoln(err)
			} else {
				klog.Warningln(err)
			}
			return
		}
		parser := logparser.NewParser(ch, nil, c.logEmitter(containerId), multilineCollectorTimeout)
		stop := func() {
			JournaldUnsubscribe(c.cgroup)
		}
		klog.InfoS("started journald logparser", "cg", c.cgroup.Id)
		c.logParsers["journald"] = newLogParser(parser, stop)

	case cgroup.ContainerTypeDocker, cgroup.ContainerTypeContainerd, cgroup.ContainerTypeCrio:
		if c.metadata.logPath == "" {
			return
		}
		if parser := c.logParsers["stdout/stderr"]; parser != nil {
			parser.Stop()
			delete(c.logParsers, "stdout/stderr")
		}
		ch := make(chan logparser.LogEntry)
		parser := logparser.NewParser(ch, c.metadata.logDecoder, c.logEmitter(containerId), multilineCollectorTimeout)
		reader, err := logs.NewTailReader(proc.HostPath(c.metadata.logPath), ch)
		if err != nil {
			klog.Warningln(err)
			parser.Stop()
			return
		}
		klog.InfoS("started container logparser", "cg", c.cgroup.Id)
		c.logParsers["stdout/stderr"] = newLogParser(parser, reader.Stop)
	}
}

func (c *Container) gc(now time.Time) {
	c.revalidateSockets(now, true)
}

// revalidateSockets reconciles the listens with the kernel's sockets: gone ones close, and one
// no registered process owns moves to the registered process holding its socket. gc also drops
// the connections the scan no longer finds; a listen resync (after a listen's owner exited)
// doesn't, so one another process keeps open is reported again within seconds.
func (c *Container) revalidateSockets(now time.Time, gcConnections bool) {
	c.lock.Lock()
	listens, established, complete := c.scanSocketsLocked()
	var pending pendingListens
	if complete {
		pending = c.closeGoneListensLocked(now, listens)
	}
	if gcConnections {
		c.gcConnectionsLocked(now, established)
	}
	c.lock.Unlock()

	c.attributeMissingListens(now, pending, readInodeOwners)
}

func (c *Container) gcConnectionsLocked(now time.Time, established map[ConnectionKey]struct{}) {
	establishedDst := map[common.HostPort]struct{}{}
	establishedMetricDst := map[common.HostPort]struct{}{}
	for k, conn := range c.activeConnections {
		pidFd := PidFd{Pid: conn.Pid, Fd: conn.Fd}
		if _, ok := established[k]; !ok {
			delete(c.activeConnections, k)
			if conn == c.connectionsByPidFd[pidFd] {
				delete(c.connectionsByPidFd, pidFd)
			}
			continue
		} else {
			establishedDst[conn.DestinationKey.Destination()] = struct{}{}
			establishedMetricDst[conn.DestinationKey.ForMetrics().Destination()] = struct{}{}
		}
		if !conn.Closed.IsZero() && now.Sub(conn.Closed) > gcInterval {
			delete(c.activeConnections, k)
			if conn == c.connectionsByPidFd[pidFd] {
				delete(c.connectionsByPidFd, pidFd)
			}
		}
	}
	c.expirePendingL7(now)
	c.expireIgnoredConnections(now)
	for k, conn := range c.replacedConnections {
		if now.Sub(conn.Closed) > gcInterval {
			delete(c.replacedConnections, k)
		}
	}
	for dst, at := range c.lastConnectionAttempts {
		_, active := establishedDst[dst]
		if !active && !at.IsZero() && now.Sub(at) > gcInterval {
			delete(c.lastConnectionAttempts, dst)
		}
	}
	// Series are keyed by the label destination, which several raw destinations can feed:
	// they expire only when none of them has had an attempt or a connection for gcInterval.
	for dst, at := range c.lastMetricAttempts {
		_, active := establishedMetricDst[dst]
		if !active && !at.IsZero() && now.Sub(at) > gcInterval {
			delete(c.lastMetricAttempts, dst)
			delete(c.failedConnectionAttempts, dst)
			for d := range c.connectionStats {
				if d.Destination() == dst {
					delete(c.connectionStats, d)
				}
			}
			c.l7Stats.delete(dst)
		}
	}
}

// scanSocketsLocked reads the kernel's TCP sockets of every network namespace the container's
// processes are in; complete is false when a namespace could not be read, so its listens
// must not be judged closed.
func (c *Container) scanSocketsLocked() (map[netaddr.IPPort]string, map[ConnectionKey]struct{}, bool) {
	listens := map[netaddr.IPPort]string{}
	established := map[ConnectionKey]struct{}{}
	seenNamespaces := map[string]bool{}
	namespaces := map[string]bool{}
	for _, p := range c.processes {
		ns := p.NetNsId()
		if ns != "" {
			namespaces[ns] = true
		}
		if seenNamespaces[ns] {
			continue
		}
		sockets, err := proc.GetSockets(p.Pid)
		// A process that just exited reads as no sockets: another one of the namespace may still read it.
		if err != nil || len(sockets) == 0 {
			continue
		}
		for _, s := range sockets {
			if s.Listen {
				listens[s.SAddr] = s.Inode
			} else {
				established[ConnectionKey{src: s.SAddr, dst: s.DAddr}] = struct{}{}
			}
		}
		seenNamespaces[ns] = true
	}
	for ns := range namespaces {
		if !seenNamespaces[ns] {
			return listens, established, false
		}
	}
	return listens, established, true
}

// pendingListens are the listens a socket scan found that no registered process owns, and
// the processes registered then, whose fds may hold them.
type pendingListens struct {
	missing   map[netaddr.IPPort]string // address -> socket inode
	startedAt map[uint32]time.Time
}

// closeGoneListensLocked closes the listens actualListens lacks, ages out long-closed ones and
// returns the listens it has that no registered process owns. It must run under the same hold
// of c.lock as the scan that read actualListens: a listen opened after the scan would
// otherwise be closed.
func (c *Container) closeGoneListensLocked(now time.Time, actualListens map[netaddr.IPPort]string) pendingListens {
	for addr, byPid := range c.listens {
		if _, open := actualListens[addr]; open {
			continue
		}
		klog.Warningln("deleting the outdated listen:", addr)
		for _, details := range byPid {
			if details.ClosedAt.IsZero() {
				details.ClosedAt = now
			}
		}
	}
	for addr, pids := range c.listens {
		for pid, details := range pids {
			if !details.ClosedAt.IsZero() && now.Sub(details.ClosedAt) > gcInterval {
				delete(c.listens[addr], pid)
			}
		}
		if len(c.listens[addr]) == 0 {
			delete(c.listens, addr)
		}
	}

	missing := map[netaddr.IPPort]string{}
	for addr, inode := range actualListens {
		if owned, _ := c.listenOwnershipLocked(addr); !owned {
			missing[addr] = inode
		}
	}
	if len(missing) == 0 {
		return pendingListens{}
	}
	startedAt := make(map[uint32]time.Time, len(c.processes))
	for pid, p := range c.processes {
		startedAt[pid] = p.StartedAt
	}
	return pendingListens{missing: missing, startedAt: startedAt}
}

// listenOwnershipLocked reports whether a registered process has an open entry of the listen
// on addr and, if none has, whether an unregistered one has: the listen is then orphaned.
func (c *Container) listenOwnershipLocked(addr netaddr.IPPort) (owned, orphaned bool) {
	for pid, details := range c.listens[addr] {
		if !details.ClosedAt.IsZero() {
			continue
		}
		if c.processes[pid] != nil {
			return true, false
		}
		orphaned = true
	}
	return false, orphaned
}

// attributeMissingListens gives each pending listen to the registered process holding its
// socket. owners reads the processes' fds without c.lock: in a container with many fds that
// takes long, and Collect and the registry's event loop wait on the lock. What changed
// meanwhile is checked again under it.
func (c *Container) attributeMissingListens(now time.Time, pending pendingListens,
	owners func(startedAt map[uint32]time.Time) map[string]uint32) {
	if len(pending.missing) == 0 {
		return
	}
	inodeToPid := owners(pending.startedAt)

	c.lock.Lock()
	defer c.lock.Unlock()
	select {
	case <-c.done: // removed while the fds were read
		return
	default:
	}
	for addr, inode := range pending.missing {
		owned, orphaned := c.listenOwnershipLocked(addr)
		if owned { // its listen event was handled while the fds were read
			continue
		}
		pid, found := inodeToPid[inode]
		if !found || c.processes[pid] == nil {
			if orphaned {
				agentMetrics.listensUnattributed.Inc()
			}
			continue
		}
		for owner := range c.listens[addr] {
			if c.processes[owner] == nil {
				delete(c.listens[addr], owner)
			}
		}
		klog.Warningln("missing listen found:", addr, pid)
		source := attributionGCMissing
		if orphaned {
			source = attributionGCRekey
		}
		agentMetrics.listenAttributions.WithLabelValues(source).Inc()
		c.onListenOpen(pid, addr, true)
	}
}

// readInodeOwners maps the socket inodes the given processes hold to one of them. It reads
// /proc and takes no lock.
func readInodeOwners(startedAt map[uint32]time.Time) map[string]uint32 {
	fdsByPid := map[uint32][]proc.Fd{}
	for pid := range startedAt {
		fds, err := readFdsFn(pid)
		if err != nil {
			klog.Warningln(err)
			continue
		}
		fdsByPid[pid] = fds
	}
	return pickInodeOwners(fdsByPid, startedAt)
}

// pickInodeOwners gives each socket inode to the earliest-started process holding it (the
// lowest pid on a tie), so a pre-fork server's listens stay with its master.
func pickInodeOwners(fdsByPid map[uint32][]proc.Fd, startedAt map[uint32]time.Time) map[string]uint32 {
	res := map[string]uint32{}
	for pid, fds := range fdsByPid {
		for _, fd := range fds {
			if fd.SocketInode == "" {
				continue
			}
			current, taken := res[fd.SocketInode]
			if !taken || startedAt[pid].Before(startedAt[current]) ||
				startedAt[pid].Equal(startedAt[current]) && pid < current {
				res[fd.SocketInode] = pid
			}
		}
	}
	return res
}

func (c *Container) attachTlsUprobes(tracer *ebpftracer.Tracer, pid uint32) {
	p := c.processes[pid]
	if p == nil {
		return
	}
	if !p.openSslUprobesChecked {
		p.addUprobes(tracer.AttachOpenSslUprobes(pid))
		p.openSslUprobesChecked = true
	}
	if !p.goTlsUprobesChecked {
		uprobes, isGolangApp := tracer.AttachGoTlsUprobes(pid)
		p.isGolangApp = isGolangApp
		p.addUprobes(uprobes)
		p.goTlsUprobesChecked = true
	}
}

func resolveFd(pid uint32, fd uint64) (mntId string, logPath string) {
	info := proc.GetFdInfo(pid, fd)
	if info == nil {
		return
	}
	switch {
	case info.Flags&os.O_WRONLY == 0 && info.Flags&os.O_RDWR == 0,
		!strings.HasPrefix(info.Dest, "/"),
		strings.HasPrefix(info.Dest, "/proc/"),
		strings.HasPrefix(info.Dest, "/dev/"),
		strings.HasPrefix(info.Dest, "/sys/"),
		strings.HasSuffix(info.Dest, "(deleted)"):
		return
	}
	mntId = info.MntId

	if info.Flags&os.O_WRONLY != 0 && strings.HasPrefix(info.Dest, "/var/log/") &&
		!strings.HasPrefix(info.Dest, "/var/log/pods/") &&
		!strings.HasPrefix(info.Dest, "/var/log/containers/") &&
		!strings.HasPrefix(info.Dest, "/var/log/journal/") {

		logPath = info.Dest
	}
	return
}

func counter(desc *prometheus.Desc, value float64, labelValues ...string) prometheus.Metric {
	return prometheus.MustNewConstMetric(desc, prometheus.CounterValue, value, labelValues...)
}

// counterSince is a counter that started at since, so a first reading is spread over the time it covers; a
// plain counter when since is unknown.
func counterSince(desc *prometheus.Desc, value float64, since time.Time, labelValues ...string) prometheus.Metric {
	if since.IsZero() {
		return counter(desc, value, labelValues...)
	}
	return prometheus.MustNewConstMetricWithCreatedTimestamp(desc, prometheus.CounterValue, value, since, labelValues...)
}

// countersStartLocked is when the container's cgroup counters started: its cgroup's creation, or its first
// process's start when earlier or the cgroup's is unknown.
func (c *Container) countersStartLocked() time.Time {
	if !c.countersStart.IsZero() {
		return c.countersStart
	}
	c.countersStart = c.firstStartedAt
	if c.cgroup == nil {
		return c.countersStart
	}
	if created := c.cgroup.CreatedAt(); !created.IsZero() && (c.countersStart.IsZero() || created.Before(c.countersStart)) {
		c.countersStart = created
	}
	return c.countersStart
}

// containerInfoMetric is container_info; its label values follow metrics.ContainerInfo's labels.
func containerInfoMetric(md *ContainerMetadata) prometheus.Metric {
	return gauge(metrics.ContainerInfo, 1, md.image, md.systemdTriggeredBy,
		md.runtimeID, md.imageID, md.otelServiceName, md.otelServiceVersion)
}

func gauge(desc *prometheus.Desc, value float64, labelValues ...string) prometheus.Metric {
	return prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, value, labelValues...)
}
