// Copyright Codexray
// Derived from coroot/coroot-node-agent (https://github.com/coroot/coroot-node-agent).
// SPDX-License-Identifier: Apache-2.0

package containers

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codifinary/codexray-node-agent/cgroup"
	"github.com/codifinary/codexray-node-agent/common"
	"github.com/codifinary/codexray-node-agent/diag"
	"github.com/codifinary/codexray-node-agent/ebpftracer"
	"github.com/codifinary/codexray-node-agent/flags"
	"github.com/codifinary/codexray-node-agent/gpu"
	"github.com/codifinary/codexray-node-agent/proc"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/vishvananda/netns"
	"inet.af/netaddr"
	"k8s.io/klog/v2"
)

const (
	MinTrafficStatsUpdateInterval = 5 * time.Second
	IgnoredContainersCacheTTL     = 15 * time.Second
)

var (
	selfNetNs                = netns.None()
	hostNetNsId              = netns.None().UniqueId()
	agentPid                 = uint32(os.Getpid())
	containerIdRegexp        = regexp.MustCompile(`[a-z0-9]{64}`)
	cronjobPodName           = regexp.MustCompile(`([a-z0-9-]+)-([0-9]{8})-[bcdfghjklmnpqrstvwxz2456789]{5}`)
	cronjobPodScheduleWindow = 7 * 24 * time.Hour
)

type ProcessInfo struct {
	Pid         uint32
	ContainerId ContainerID
	StartedAt   time.Time
	Flags       proc.Flags
}

type Registry struct {
	reg prometheus.Registerer

	tracer *ebpftracer.Tracer
	events chan ebpftracer.Event

	containersById         map[ContainerID]*Container
	containersByCgroupId   map[string]*Container
	containersByPid        map[uint32]*Container
	containersByPidIgnored map[uint32]*time.Time
	// exitedPids keeps the container of each pid that exited in the last exitedPidTTL: a
	// listen event can arrive after its process has already exited.
	exitedPids         map[uint32]exitedPid
	exitedPidsPrunedAt time.Time
	// recentStarts is when each container last registered a process, within recentStartWindow:
	// a listen whose process exited unseen was most likely handed to a process one of them just
	// started. It is pruned on every gc tick and when a container is removed.
	recentStarts       map[*Container]time.Time
	containerCapLogged bool
	capped             cappedContainers
	ip2fqdn            map[netaddr.IP]*common.Domain
	ip2fqdnLock        sync.RWMutex

	processInfoCh chan<- ProcessInfo

	ebpfStatsLastUpdated time.Time
	ebpfStatsLock        sync.Mutex
	trafficStatsUpdateCh chan *TrafficStatsUpdate
	nodejsStatsUpdateCh  chan *NodejsStatsUpdate
	pythonStatsUpdateCh  chan *PythonStatsUpdate

	gpuProcessUsageSampleChan chan gpu.ProcessUsageSample
}

func NewRegistry(reg prometheus.Registerer, processInfoCh chan<- ProcessInfo, gpuProcessUsageSampleChan chan gpu.ProcessUsageSample) (*Registry, error) {
	ns, err := proc.GetSelfNetNs()
	if err != nil {
		return nil, err
	}
	selfNetNs = ns
	hostNetNs, err := proc.GetHostNetNs()
	if err != nil {
		return nil, err
	}
	defer hostNetNs.Close()
	hostNetNsId = hostNetNs.UniqueId()

	err = proc.ExecuteInNetNs(hostNetNs, selfNetNs, func() error {
		if err := TaskstatsInit(); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = cgroup.Init(); err != nil {
		return nil, err
	}
	if err = DockerdInit(); err != nil {
		klog.Warningln(err)
	}
	if err = ContainerdInit(); err != nil {
		klog.Warningln(err)
	}
	if err = CrioInit(); err != nil {
		klog.Warningln(err)
	}
	if flags.Telemetry.LogPipeline() {
		if err = JournaldInit(); err != nil {
			klog.Warningln(err)
		}
	}

	r := &Registry{
		reg:                    reg,
		events:                 make(chan ebpftracer.Event, 10000),
		containersById:         map[ContainerID]*Container{},
		containersByCgroupId:   map[string]*Container{},
		containersByPid:        map[uint32]*Container{},
		containersByPidIgnored: map[uint32]*time.Time{},
		exitedPids:             map[uint32]exitedPid{},
		recentStarts:           map[*Container]time.Time{},
		ip2fqdn:                map[netaddr.IP]*common.Domain{},

		processInfoCh: processInfoCh,

		// L7 eBPF programs and TLS uprobes are needed for either L7 metrics or L7 traces.
		tracer: ebpftracer.NewTracer(hostNetNs, selfNetNs, !flags.Telemetry.L7Probes(), *flags.L7EventsBufferPages),

		trafficStatsUpdateCh: make(chan *TrafficStatsUpdate),
		nodejsStatsUpdateCh:  make(chan *NodejsStatsUpdate),
		pythonStatsUpdateCh:  make(chan *PythonStatsUpdate),

		gpuProcessUsageSampleChan: gpuProcessUsageSampleChan,
	}
	if err = reg.Register(r); err != nil {
		return nil, err
	}
	for _, c := range append(agentMetrics.collectors(), ebpftracer.Metrics()...) {
		if err = reg.Register(c); err != nil {
			return nil, err
		}
	}
	diag.SetEventQueue(func() int { return len(r.events) }, func() int { return cap(r.events) })
	go r.handleEvents(r.events)
	if err = r.tracer.Run(r.events); err != nil {
		close(r.events)
		return nil, err
	}

	return r, nil
}

func (r *Registry) Describe(ch chan<- *prometheus.Desc) {
	ch <- metrics.Ip2Fqdn
}

func (r *Registry) Collect(ch chan<- prometheus.Metric) {
	r.ip2fqdnLock.RLock()
	defer r.ip2fqdnLock.RUnlock()
	for ip, domain := range r.ip2fqdn {
		if domain.SpecifyIP {
			ch <- gauge(metrics.Ip2Fqdn, 1, ip.String(), domain.FQDN)
		}
	}
}

func (r *Registry) Close() {
	r.tracer.Close()
	close(r.events)
}

func (r *Registry) handleEvents(ch <-chan ebpftracer.Event) {
	gcTicker := time.NewTicker(gcInterval)
	defer gcTicker.Stop()
	for {
		select {
		case now := <-gcTicker.C:
			for pid, c := range r.containersByPid {
				cg, err := proc.ReadCgroup(pid)
				if err != nil {
					delete(r.containersByPid, pid)
					if c != nil {
						c.onProcessExit(pid, false)
					}
					continue
				}
				if c != nil && cg.Id != c.cgroup.Id {
					delete(r.containersByPid, pid)
					c.onProcessExit(pid, false)
				}
			}
			r.containersByPidIgnored = map[uint32]*time.Time{}
			r.pruneRecentStarts(now)
			r.pruneExitedPids(now)
			r.capped.prune(now.Add(-2 * gcInterval))
			activeIPs := map[netaddr.IP]struct{}{}
			for id, c := range r.containersById {
				// c.gc deletes from this map under c.lock on the container's own goroutine.
				c.lock.Lock()
				for dst := range c.lastConnectionAttempts {
					activeIPs[dst.IP()] = struct{}{}
				}
				c.lock.Unlock()
				if !c.Dead(now) {
					continue
				}
				klog.Infoln("deleting dead container:", id)
				for cg, cc := range r.containersByCgroupId {
					if cc == c {
						delete(r.containersByCgroupId, cg)
					}
				}
				for pid, cc := range r.containersByPid {
					if cc == c {
						delete(r.containersByPid, pid)
					}
				}
				if ok := prometheus.WrapRegistererWith(prometheus.Labels{"container_id": string(c.id), "app_id": c.appId}, r.reg).Unregister(c); !ok {
					klog.Warningln("failed to unregister container:", id)
				}
				delete(r.containersById, id)
				delete(r.recentStarts, c)
				c.Close()
			}
			r.ip2fqdnLock.Lock()
			for ip := range r.ip2fqdn {
				if _, ok := activeIPs[ip]; !ok {
					delete(r.ip2fqdn, ip)
				}
			}
			r.ip2fqdnLock.Unlock()
		case u := <-r.trafficStatsUpdateCh:
			if u == nil {
				continue
			}
			if c := r.containersByPid[u.Pid]; c != nil {
				c.updateTrafficStats(u)
			}
		case u := <-r.nodejsStatsUpdateCh:
			if u == nil {
				continue
			}
			if c := r.containersByPid[u.Pid]; c != nil {
				c.updateNodejsStats(*u)
			}
		case u := <-r.pythonStatsUpdateCh:
			if u == nil {
				continue
			}
			if c := r.containersByPid[u.Pid]; c != nil {
				c.updatePythonStats(*u)
			}
		case sample := <-r.gpuProcessUsageSampleChan:
			if c := r.containersByPid[sample.Pid]; c != nil {
				if p := c.processes[sample.Pid]; p != nil {
					p.addGpuUsageSample(sample)
				}
			}
		case e, more := <-ch:
			if !more {
				return
			}
			switch e.Type {
			case ebpftracer.EventTypeProcessStart:
				r.revalidatePidMapping(e.Pid)
				if c := r.getOrCreateContainer(e.Pid); c != nil {
					p := c.onProcessStart(e.Pid)
					if p != nil {
						r.recentStarts[c] = time.Now()
					}
					r.handoffProcess(c, p)
				}
			case ebpftracer.EventTypeProcessExit:
				if c := r.containersByPid[e.Pid]; c != nil {
					c.onProcessExit(e.Pid, e.Reason == ebpftracer.EventReasonOOMKill)
					r.rememberExitedPid(e.Pid, c, time.Now())
				}
				delete(r.containersByPid, e.Pid)

			case ebpftracer.EventTypeFileOpen:
				if c := r.getOrCreateContainer(e.Pid); c != nil {
					c.onFileOpen(e.Pid, e.Fd, e.Mnt, e.Log)
				}

			case ebpftracer.EventTypeListenOpen:
				r.handleListenOpen(e.Pid, e.SrcAddr)
			case ebpftracer.EventTypeListenClose:
				if c := r.containersByPid[e.Pid]; c != nil {
					c.onListenClose(e.Pid, e.SrcAddr)
				}

			case ebpftracer.EventTypeConnectionOpen:
				if c := r.getOrCreateContainer(e.Pid); c != nil {
					r.ensureProcess(c, e.Pid)
					c.onConnectionOpen(e.Pid, e.Fd, e.SrcAddr, e.DstAddr, e.ActualDstAddr, e.Timestamp, false, e.Duration)
					c.attachTlsUprobes(r.tracer, e.Pid)
				} else {
					klog.Infoln("TCP connection from unknown container", e)
				}
			case ebpftracer.EventTypeConnectionError:
				if c := r.getOrCreateContainer(e.Pid); c != nil {
					r.ensureProcess(c, e.Pid)
					c.onConnectionOpen(e.Pid, e.Fd, e.SrcAddr, e.DstAddr, e.ActualDstAddr, 0, true, e.Duration)
				} else {
					klog.Infoln("TCP connection error from unknown container", e)
				}
			case ebpftracer.EventTypeConnectionClose:
				if c := r.containersByPid[e.Pid]; c != nil {
					c.onConnectionClose(e)
				}
			case ebpftracer.EventTypeTCPRetransmit:
				for _, c := range r.containersById {
					if c.onRetransmission(e.SrcAddr, e.DstAddr) {
						break
					}
				}
			case ebpftracer.EventTypeL7Request:
				if e.L7Request == nil {
					continue
				}
				if c := r.containersByPid[e.Pid]; c != nil {
					ip2fqdn := c.onL7Request(e.Pid, e.Fd, e.Timestamp, e.L7Request)
					r.ip2fqdnLock.Lock()
					for ip, domain := range ip2fqdn {
						r.ip2fqdn[ip] = domain
					}
					r.ip2fqdnLock.Unlock()
				}
			}
		}
	}
}

type exitedPid struct {
	container *Container
	at        time.Time
}

// exitedPidTTL is how long after a process exits its late listen events are still tied to its container.
const exitedPidTTL = 30 * time.Second

// maxExitedPids caps exitedPids: in a fork storm, exitedPidTTL of exits could otherwise
// approach pid_max. A late listen of a pid it had no room for falls back to resyncing the
// containers that just started a process.
const maxExitedPids = 1 << 16

func (r *Registry) rememberExitedPid(pid uint32, c *Container, now time.Time) {
	if now.Sub(r.exitedPidsPrunedAt) >= exitedPidTTL {
		r.pruneExitedPids(now)
	}
	if _, known := r.exitedPids[pid]; !known && len(r.exitedPids) >= maxExitedPids {
		return
	}
	r.exitedPids[pid] = exitedPid{container: c, at: now}
}

// pruneExitedPids forgets the pids that exited exitedPidTTL or longer ago.
func (r *Registry) pruneExitedPids(now time.Time) {
	for p, exited := range r.exitedPids {
		if now.Sub(exited.at) >= exitedPidTTL {
			delete(r.exitedPids, p)
		}
	}
	r.exitedPidsPrunedAt = now
}

// recentStartWindow is how recently a container must have registered a process for an unseen
// pid's listen to resync it: the socket went to a process started around the listen.
const recentStartWindow = 10 * time.Second

// pruneRecentStarts forgets the containers that registered no process within recentStartWindow,
// so the map holds only containers a listen may still be resynced for.
func (r *Registry) pruneRecentStarts(now time.Time) {
	for c, at := range r.recentStarts {
		if now.Sub(at) >= recentStartWindow {
			delete(r.recentStarts, c)
		}
	}
}

// requestListenResyncsFor asks for a listen resync of the container pid exited from, or else of
// every container that registered a process within recentStartWindow; it reports whether it asked any.
func (r *Registry) requestListenResyncsFor(pid uint32, now time.Time) bool {
	if exited, ok := r.exitedPids[pid]; ok && now.Sub(exited.at) < exitedPidTTL {
		exited.container.requestListenResync()
		return true
	}
	r.pruneRecentStarts(now)
	for c := range r.recentStarts {
		c.requestListenResync()
	}
	return len(r.recentStarts) > 0
}

// revalidatePidMapping forgets pid's container when the pid now lives in another cgroup: pids
// wrap around and a process-exit event can be missed.
func (r *Registry) revalidatePidMapping(pid uint32) {
	c, seen := r.containersByPid[pid]
	switch {
	case c == nil && seen: // ignored
		delete(r.containersByPid, pid)
	case c != nil:
		cg, err := proc.ReadCgroup(pid)
		if err != nil || cg.Id != c.cgroup.Id {
			delete(r.containersByPid, pid)
			c.onProcessExit(pid, false)
			r.rememberExitedPid(pid, c, time.Now())
		}
	}
}

// handleListenOpen stores a listen with its container, registering the listening process
// first if its start event was missed or could not be handled: an unregistered owner's
// listen is never reported.
func (r *Registry) handleListenOpen(pid uint32, addr netaddr.IPPort) {
	if common.PortFilter.ShouldBeSkipped(addr.Port()) {
		agentMetrics.listenOpenEvents.WithLabelValues(listenPortFiltered).Inc()
		return
	}
	r.revalidatePidMapping(pid)
	c := r.getOrCreateContainer(pid)
	if c == nil && r.containersByPidIgnored[pid] != nil {
		// A process outside any tracked container: no container's resync can find its socket.
		agentMetrics.listenOpenEvents.WithLabelValues(listenIgnored).Inc()
		return
	}
	if c == nil {
		// A forking daemon's listener often exits before its listen event is handled, even
		// before its start event is; the socket then lives on in a child, which a resync of
		// the child's container finds.
		if r.requestListenResyncsFor(pid, time.Now()) {
			agentMetrics.listenOpenEvents.WithLabelValues(listenResyncRequested).Inc()
			return
		}
		agentMetrics.listenOpenEvents.WithLabelValues(listenNoContainer).Inc()
		klog.Infoln("TCP listen open from unknown container", pid, addr)
		return
	}
	if p := c.ensureProcess(pid); p != nil {
		agentMetrics.listenAttributions.WithLabelValues(attributionEventRetry).Inc()
		r.handoffProcess(c, p)
	}
	agentMetrics.listenOpenEvents.WithLabelValues(listenStored).Inc()
	c.onListenOpen(pid, addr, false)
}

// handoffProcess passes a newly registered process to the profiler.
func (r *Registry) handoffProcess(c *Container, p *Process) {
	if r.processInfoCh == nil || p == nil {
		return
	}
	// Never block the event loop on the profiler: a stalled handoff used to
	// back up every eBPF event (and, through Collect, every scrape).
	select {
	case r.processInfoCh <- ProcessInfo{Pid: p.Pid, ContainerId: c.id, StartedAt: p.StartedAt, Flags: p.flags()}:
	default:
		diag.DroppedTotal.WithLabelValues("profiling", "process_handoff_queue_full").Inc()
	}
}

// ensureProcess registers pid in c if its process-start event has not been processed yet.
// Process events are read from a separate perf buffer with a longer read deadline than
// connection events, so the first connections of a just-started process (CLI tools, cron
// jobs, benchmark phases) used to be dropped as coming from an unknown process.
func (r *Registry) ensureProcess(c *Container, pid uint32) {
	r.handoffProcess(c, c.ensureProcess(pid))
}

func (r *Registry) getOrCreateContainer(pid uint32) *Container {
	if c := r.containersByPid[pid]; c != nil {
		return c
	} else {
		if t := r.containersByPidIgnored[pid]; t != nil {
			if time.Since(*t) < IgnoredContainersCacheTTL {
				return nil
			} else {
				delete(r.containersByPidIgnored, pid)
			}
		}
	}
	cg, err := proc.ReadCgroup(pid)
	if err != nil {
		if !common.IsNotExist(err) {
			agentMetrics.containerLookupFailures.WithLabelValues(lookupCgroup).Inc()
			klog.Warningln("failed to read proc cgroup:", err)
		}
		return nil
	}
	if c := r.containersByCgroupId[cg.Id]; c != nil {
		r.containersByPid[pid] = c
		return c
	}
	if cg.ContainerType == cgroup.ContainerTypeSandbox {
		cmdline := proc.GetCmdline(pid)
		parts := bytes.Split(cmdline, []byte{0})
		if len(parts) > 0 {
			cmd := parts[0]
			lastArg := parts[len(parts)-1]
			if (bytes.HasSuffix(cmd, []byte("runsc-sandbox")) || bytes.HasSuffix(cmd, []byte("runsc"))) && containerIdRegexp.Match(lastArg) {
				cg.ContainerId = string(lastArg)
			}
		}
	}
	md, err := getContainerMetadata(cg)
	if err != nil {
		agentMetrics.containerLookupFailures.WithLabelValues(lookupMetadata).Inc()
		klog.Warningf("failed to get container metadata for pid %d -> %s: %s", pid, cg.Id, err)
		return nil
	}
	id := calcId(cg, md)
	klog.Infof("calculated container id %d -> %s -> %s", pid, cg.Id, id)
	if id == "" {
		if cg.Id == "/init.scope" && pid != 1 {
			klog.InfoS("ignoring without persisting", "cg", cg.Id, "pid", pid)
		} else {
			klog.InfoS("ignoring", "cg", cg.Id, "pid", pid)
			t := time.Now()
			r.containersByPidIgnored[pid] = &t
		}
		return nil
	}
	if common.ContainerFilter.ShouldBeSkipped(string(id)) {
		klog.InfoS("skipping due to user-defined settings", "id", id, "pid", pid)
		t := time.Now()
		r.containersByPidIgnored[pid] = &t
		return nil
	}

	if c := r.containersById[id]; c != nil {
		klog.Warningln("id conflict:", id)
		c.lock.Lock()
		if cg.CreatedAt().After(c.cgroup.CreatedAt()) {
			c.cgroup = cg
			c.metadata = md
			c.publishAge()
			c.runLogParser("")
		}
		c.lock.Unlock()
		r.containersByPid[pid] = c
		r.containersByCgroupId[cg.Id] = c
		return c
	}
	if max := *flags.MaxMonitoredContainers; max > 0 && len(r.containersById) >= max {
		// The cap bounds even a valid allowlist. The pid is retried after
		// IgnoredContainersCacheTTL, so the container is picked up once others go away.
		if r.capped.add(id, time.Now()) {
			diag.DroppedTotal.WithLabelValues("containers", "cap").Inc()
		}
		if !r.containerCapLogged {
			r.containerCapLogged = true
			klog.Warningf("--max-monitored-containers=%d reached: %s and other new containers are not monitored; narrow the allowlist or raise the cap", max, id)
		}
		t := time.Now()
		r.containersByPidIgnored[pid] = &t
		return nil
	}
	c, err := NewContainer(id, cg, md, pid, r)
	if err != nil {
		agentMetrics.containerLookupFailures.WithLabelValues(lookupCreate).Inc()
		klog.Warningf("failed to create container pid=%d cg=%s id=%s: %s", pid, cg.Id, id, err)
		return nil
	}
	r.capped.forget(id)
	klog.InfoS("detected a new container", "pid", pid, "cg", cg.Id, "id", id, "app", c.appId)
	if err := prometheus.WrapRegistererWith(prometheus.Labels{"container_id": string(id), "app_id": c.appId}, r.reg).Register(c); err != nil {
		agentMetrics.containerLookupFailures.WithLabelValues(lookupRegister).Inc()
		klog.Warningln("failed to register container:", err)
		return nil
	}
	r.containersByPid[pid] = c
	r.containersByCgroupId[cg.Id] = c
	r.containersById[id] = c
	return c
}

func (r *Registry) updateStatsFromEbpfMapsIfNecessary() {
	r.ebpfStatsLock.Lock()
	defer r.ebpfStatsLock.Unlock()

	if time.Now().Sub(r.ebpfStatsLastUpdated) < MinTrafficStatsUpdateInterval {
		return
	}

	r.updateTrafficStats()
	r.updateNodejsStats()
	r.updatePythonStats()

	r.ebpfStatsLastUpdated = time.Now()
}

func (r *Registry) updateTrafficStats() {
	iter := r.tracer.ActiveConnectionsIterator()
	cid := ebpftracer.ConnectionId{}
	stats := ebpftracer.Connection{}
	for iter.Next(&cid, &stats) {
		r.trafficStatsUpdateCh <- &TrafficStatsUpdate{
			Pid:           cid.PID,
			FD:            cid.FD,
			BytesSent:     stats.BytesSent,
			BytesReceived: stats.BytesReceived,
		}
	}
	if err := iter.Err(); err != nil {
		klog.Warningln(err)
	}
	r.trafficStatsUpdateCh <- nil
}

func (r *Registry) updateNodejsStats() {
	iter := r.tracer.NodejsStatsIterator()
	var pid uint64
	stats := ebpftracer.NodejsStats{}

	for iter.Next(&pid, &stats) {
		r.nodejsStatsUpdateCh <- &NodejsStatsUpdate{Pid: uint32(pid), Stats: stats}
	}

	if err := iter.Err(); err != nil {
		klog.Warningln(err)
	}
	r.nodejsStatsUpdateCh <- nil
}

func (r *Registry) updatePythonStats() {
	iter := r.tracer.PythonStatsIterator()
	var pid uint64
	stats := ebpftracer.PythonStats{}

	for iter.Next(&pid, &stats) {
		r.pythonStatsUpdateCh <- &PythonStatsUpdate{Pid: uint32(pid), Stats: stats}
	}

	if err := iter.Err(); err != nil {
		klog.Warningln(err)
	}
	r.pythonStatsUpdateCh <- nil
}

func (r *Registry) getDomain(ip netaddr.IP) *common.Domain {
	r.ip2fqdnLock.RLock()
	defer r.ip2fqdnLock.RUnlock()
	return r.ip2fqdn[ip]
}

func calcId(cg *cgroup.Cgroup, md *ContainerMetadata) ContainerID {
	switch cg.ContainerType {
	case cgroup.ContainerTypeSystemdService:
		if strings.HasPrefix(cg.ContainerId, "/system.slice/crio-conmon-") {
			return ""
		}
		return ContainerID(cg.ContainerId)
	case cgroup.ContainerTypeTalosRuntime:
		return ContainerID(cg.ContainerId)
	case cgroup.ContainerTypeDocker, cgroup.ContainerTypeContainerd, cgroup.ContainerTypeSandbox, cgroup.ContainerTypeCrio:
	default:
		return ""
	}
	if cg.ContainerId == "" {
		return ""
	}
	if md.labels["io.kubernetes.pod.name"] != "" {
		pod := md.labels["io.kubernetes.pod.name"]
		namespace := md.labels["io.kubernetes.pod.namespace"]
		name := md.labels["io.kubernetes.container.name"]
		if cg.ContainerType == cgroup.ContainerTypeSandbox {
			name = "sandbox"
		}
		if name == "" || name == "POD" { // skip pause containers
			return ""
		}
		if g := cronjobPodName.FindStringSubmatch(pod); len(g) == 3 {
			now := time.Now()
			tsMiniutes, _ := strconv.ParseUint(g[2], 10, 64)
			scheduledAt := time.Unix(int64(tsMiniutes)*60, 0)
			if scheduledAt.After(now.Add(-cronjobPodScheduleWindow)) && scheduledAt.Before(now.Add(cronjobPodScheduleWindow)) {
				return ContainerID(fmt.Sprintf("/k8s-cronjob/%s/%s/%s", namespace, g[1], name))
			}
		}
		return ContainerID(fmt.Sprintf("/k8s/%s/%s/%s", namespace, pod, name))
	}
	if taskNameParts := strings.SplitN(md.labels["com.docker.swarm.task.name"], ".", 3); len(taskNameParts) == 3 {
		namespace := md.labels["com.docker.stack.namespace"]
		service := md.labels["com.docker.swarm.service.name"]
		if namespace != "" {
			service = strings.TrimPrefix(service, namespace+"_")
		}
		if namespace == "" {
			namespace = "_"
		}
		return ContainerID(fmt.Sprintf("/swarm/%s/%s/%s", namespace, service, taskNameParts[1]))
	}
	nomad := make([]string, 0, len(nomadEnvKeys))
	for _, k := range nomadEnvKeys {
		if v := md.env[k]; v != "" {
			nomad = append(nomad, v)
		}
	}
	if len(nomad) == len(nomadEnvKeys) {
		return ContainerID("/nomad/" + strings.Join(nomad, "/"))
	}
	if md.name == "" { // should be "pure" dockerd container here
		klog.Warningln("empty dockerd container name for:", cg.ContainerId)
		return ""
	}
	return ContainerID("/docker/" + md.name)
}

func getContainerMetadata(cg *cgroup.Cgroup) (*ContainerMetadata, error) {
	switch cg.ContainerType {
	case cgroup.ContainerTypeSystemdService:
		md := &ContainerMetadata{}
		md.systemdTriggeredBy = SystemdTriggeredBy(cg.ContainerId)
		return md, nil
	case cgroup.ContainerTypeDocker, cgroup.ContainerTypeContainerd, cgroup.ContainerTypeSandbox, cgroup.ContainerTypeCrio:
	default:
		return &ContainerMetadata{}, nil
	}
	if cg.ContainerId == "" {
		return &ContainerMetadata{}, nil
	}
	if cg.ContainerType == cgroup.ContainerTypeCrio {
		return CrioInspect(cg.ContainerId)
	}
	var dockerdErr error
	if dockerdClient != nil {
		md, err := dockerdInspectFn(cg.ContainerId)
		if err == nil {
			return md, nil
		}
		dockerdErr = err
	}
	var containerdErr error
	if containerdClient != nil {
		md, err := ContainerdInspect(cg.ContainerId)
		if err == nil {
			return md, nil
		}
		containerdErr = err
	}
	return nil, fmt.Errorf("failed to interact with dockerd (%s) or with containerd (%s)", dockerdErr, containerdErr)
}

type TrafficStatsUpdate struct {
	Pid           uint32
	FD            uint64
	BytesSent     uint64
	BytesReceived uint64
}

type NodejsStatsUpdate struct {
	Pid   uint32
	Stats ebpftracer.NodejsStats
}

type PythonStatsUpdate struct {
	Pid   uint32
	Stats ebpftracer.PythonStats
}
