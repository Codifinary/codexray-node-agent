# Changelog

All notable changes to the Codexray Node Agent are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.8.0] — 2026-12-16

Release 15-12-26: Deployments tab support (PR #71, with #64, #70 and #73) on top of 1.7.4 (`--public-destination-mode`, below). 1.8.0-rc.1 (pre-prod, 14 Dec) without 1.7.4. Pairs with codexray-mainv2 2.42.6. No new flags or settings beyond 1.7.4's.

### Added
- **Version data for Docker containers:** `container_info` carries `container_runtime_id`, `image_id`, and the OTel service name and version from the container's environment, so plain Docker containers are cataloged per run.
- **Counter start times:** cgroup counters carry the container's start as `__codexray_start_unix_milli__`, so the backend spreads a new container's first reading from its start instead of showing a spike.
- **Span sampling weight:** with `TRACES_SAMPLING` below 1, kept eBPF spans carry `ot=th:` in their TraceState, so the backend counts the spans each one stands for. The rate is applied on the trace id. With adaptive sampling, error and slow spans are still always kept, with no threshold, since each stands only for itself.
- **Diagnostics** for listens, process registrations and Docker port bindings.

### Fixed
- **Listens lost to missed process events:** a listen's owner is registered when its start event was missed (taking its start time from `/proc` when taskstats can't read it); a listen moves to the live process holding its socket; listens whose event outlived their process are resynced, spaced out per container and node-wide.
- **Docker port bindings:** IPv6 and all-interface bindings are parsed, and a restarted container's bindings are re-read.
- **`container_info` stops at the last process exit**, so a stopped container no longer reads as running until gc.
- **A crash-looping container stays old enough to report:** `--min-container-age` counts from its first start, not its last restart.
- OTel service labels are kept valid UTF-8 and short.

### Notes
- Merging 1.7.3 into this work overlapped in process registration, the profiler handoff and span sampling; both sides' behaviour is kept (see the #71 merge commit `32f5b62`).
- Rollback: 1.7.4.

## [1.7.4] — 2026-12-16

### Added
- **`--public-destination-mode` / `PUBLIC_DESTINATION_MODE` (`ip` | `fqdn` | `aggregate`).**
  Bounds the cardinality of connections to public IPs that rotate (AWS S3/SQS endpoints).
  Default `ip` is unchanged. In `fqdn` and `aggregate` the `destination` label of
  `container_net_tcp_*`, `container_net_tcp_failed_connects_total` and the L7 request/latency
  series of a public IP outside the explicit `--track-public-network` prefixes becomes
  `<fqdn>:<port>` (fqdn mode, name known) or `0.0.0.0:<port>`, and `actual_destination` is
  empty. Counters and `container_net_tcp_active_connections` are summed across the merged IPs.
  Merged public IPs are no longer pinged, so they have no `container_net_latency_seconds`.
  Private ranges are never changed.
- **Visible in every mode, including the default `ip`:**
  - DNS answers of `0.0.0.0` / `::` (sinkholes) are no longer kept in the IP->FQDN map, so
    `ip_to_fqdn` no longer reports them.
  - Names that are not plain hostnames (`[A-Za-z0-9._-]`, at most 253 characters) are no longer
    kept in the IP->FQDN map. A name with invalid UTF-8 used to crash the agent at scrape.
    The DNS request counter's `domain` label is unchanged.

### Fixed
- **Concurrent map access** between the registry's GC loop and a container's own GC on
  `lastConnectionAttempts`, which could crash the agent ("concurrent map iteration and map write").

### Validated
- DR (2026-12-15/16), real rotating AWS endpoints (S3, SQS, DynamoDB) from long-running pods:
  `ip` mode identical to 1.7.3 (same destinations and service map); `fqdn`/`aggregate` cut the
  generator's `container_net_tcp_*` series and eBPF edge rows by ~95%, connection counters
  continuous across the switch. Traffic whose real backend is private (a public address NATed
  to an internal proxy) keeps its per-IP series by design.
- With L7 off (`EBPF_L7_METRICS_ENABLED`/`EBPF_L7_TRACES_ENABLED` false) the agent sees no DNS
  answers, so `fqdn` falls back to the aggregate for every public destination: use
  `PUBLIC_DESTINATION_MODE=aggregate` there.

## [1.7.3] — 2026-12-13

### Fixed
- **TCP byte counters stuck at 0 when L7 metrics and traces are off.** Connection bytes
  (`container_net_tcp_bytes_sent_total`, `container_net_tcp_bytes_received_total`) are counted
  only by the read/write syscall eBPF programs, and 1.7.0 stopped attaching those when
  `EBPF_L7_METRICS_ENABLED` and `EBPF_L7_TRACES_ENABLED` are both false (or
  `--disable-l7-tracing` is set). Every byte series then reported 0 while connects, retransmits
  and latency kept working, so traffic volume vanished from the service map and dependencies.
  - With L7 off the programs now stay attached in a bytes-only mode (`l7_config` map, set by the
    tracer before any program is attached): they add the connection's bytes and return. No L7
    request is kept and no event is sent to userspace; TLS uprobes stay off. With L7 on nothing
    changes. If the mode cannot be set, the programs are left unattached, as in 1.7.0–1.7.2.
  - Outbound connections open before the agent started are counted too, as with L7 on.
  - No new series: the byte series were exported before, at 0.
  - DR, 4 nodes, L7 off: 1.7.2 reports 0 bytes; this build reports ~144 MB/min sent and
    ~110 MB/min received on the same ~104 series as 1.7.2 with L7 on, and no L7 series.
  - Cost: the programs run inside every read/write syscall on the node, so the cost is charged
    to the workloads, not the agent. Measured with BPF run-time stats on a DR node: bytes-only
    `sys_exit_read` 235 ns and `sys_enter_write` 463 ns per call (full L7: 545 ns and 987 ns);
    all eBPF programs together 3.3 ms of CPU per second (1.7.2 with L7 on: 4.2 ms). Compared with
    1.7.2 with L7 off, a node pays roughly 0.25–0.5 µs per read/write syscall on any file
    descriptor (one map lookup when it is not a tracked connection).
  - Embedded programs are checked in CI against the 4,096-instruction limit of kernels before
    5.2 (`TestEmbeddedProgramsFitOldKernels`; read-exit programs are now 4,089;
    `sys_enter_sendmmsg` was already 5,915 and may not grow), and the bytes-only program list
    against the program (`TestL7SyscallProgramsListed`).

### Known
- `readv`/`recvmsg` reads count the size of the buffers passed, not the bytes read, and writes
  count the bytes requested; only the first 32 iovecs are counted. This is the same as with L7 on
  and older releases.

## [1.7.2] — 2026-12-10

### Fixed
- **Kafka traffic reported as ZooKeeper and HTTP/2, and Kafka requests lost.** Every write ran
  the whole protocol-check chain, in an order where HTTP/2 and ZooKeeper came before Kafka.
  Kafka clients number requests from 0 on each connection, and those with a correlation id up to
  19 also fit the ZooKeeper request check: they were lost, or reported as ZooKeeper when the reply
  happened to parse as one (NA prod: 0.25 ZooKeeper requests/s to a Kafka broker, about the rate
  of new connections). Some Kafka writes fit the loose HTTP/2 frame check (about 2% of arbitrary
  bytes), which also put HTTP series on ClickHouse's native port. A new eBPF test
  (`TestL7ProtocolDetection`, `L7_EBPF_TEST=1`, root) sends 30 Kafka and 10 ZooKeeper requests
  and one HTTP/2-shaped write: 1.7.1 reports 9 Kafka and 1 HTTP/2 on the Kafka connection; this
  build reports 30 Kafka, 10 ZooKeeper and nothing else.
  - The Kafka check also requires the request header's client_id (a nullable STRING: -1, or 1-255
    bytes starting with a printable character), accepts correlation id 0, and runs before the
    HTTP/2 and ZooKeeper checks (ClickHouse moves with it). A ZooKeeper request has 0 where
    client_id's length would be. Kafka clients that send an empty client_id are not detected.
  - A connection's protocol is pinned once one of its requests gets a matching response
    (`struct connection` gains `protocol[2]`, plain and TLS, mirrored by `ebpftracer.Connection`).
    After that only that protocol is looked for on writes and reads; HTTP/1 may still upgrade to
    HTTP/2. Connections whose protocol never gets a matched response (HTTP/2, RabbitMQ, NATS
    publishes) are checked as before.
- **Replies that span reads, and other per-protocol gaps.** A reply used to be judged by the
  first bytes of one read. Requests now stay open until the end of their reply, found in the last
  bytes of a read that drained the socket (it returned less than asked for). New eBPF test
  `TestL7Protocols` (`L7_EBPF_TEST=1`, root) runs 23 exchanges through the tracer: 1.7.1 fails 18.
  - **Postgres:** a statement ends at ReadyForQuery. INSERT/UPDATE/DELETE sent by pgx (Bind,
    Describe, Execute, Sync; reply BindComplete, NoData, ...) were never reported, and latency
    stopped at the first message. Failed if a read starts with ErrorResponse (after any
    Parse/Bind/CloseComplete or NoData) or ReadyForQuery reports a failed transaction; an error
    after rows in the same read is not seen.
  - **Redis:** a reply ends with CRLF at the end of a drained read (large replies were dropped;
    the end check read byte 1021 of longer reads). RESP3 types are recognised; `!` is a failure.
    A pipeline in one write still counts as one request.
  - **Memcached:** `END` (miss) is a reply; a `VALUE` reply ends with `END\r\n`.
  - **MySQL:** a result set ends with its EOF (or CLIENT_DEPRECATE_EOF OK) packet, not its first
    packet.
  - **MongoDB:** `ok: 0` as the first field of the reply marks it failed (status was unknown);
    write errors and compressed replies are not read.
  - **Cassandra:** protocol v3, and v5 frames (uncompressed) are recognised; v4 only before.
  - **Kafka:** each in-flight request is kept under its correlation id, and up to 5 responses in
    one read are matched (one per connection before). Status stays unknown.
  - **HTTP/1:** the method must be followed by a space.
  - **DNS over TCP:** the 2-byte length prefix is handled.
  - Postgres, MySQL, Redis and Memcached join ClickHouse in replacing a pending request with the
    next one on the connection (BPF_ANY), so a reply whose end was missed cannot block the
    connection's later requests.
  - The read programs grow from about 2,900 to 4,026 instructions; loops are written out so that
    nothing depends on the compiler unrolling them.

## [1.7.1] — 2026-12-10

ClickHouse L7 metrics and spans match the server (PR #67). Checked on DR against
`system.query_log` for 20 minutes: 12,447 queries counted vs 12,434 run, 5.8% under 5 ms vs 6.4%,
nothing over 5 s on either side. Agent memory 296–321 MiB, unchanged from 1.7.0, over a 33-minute
soak; the 24 h soak in [docs/SOAK-TEST.md](docs/SOAK-TEST.md) was not run before this release.

### Fixed
- **ClickHouse L7 metrics and spans paired queries with the wrong replies.** Measured against
  ClickHouse's own `system.query_log` for one hour of a ch-go client, 1.7.0 counted 22% fewer
  queries than ran, reported 29% under 5 ms (the server saw 3.5%), a 1-2% tail over 5-10 s the
  server never saw, and ~100 failed queries an hour when the server logged none. Three causes in
  the eBPF matching, all from the upstream code:
  - a reply ended at its first Data packet, which for an INSERT is the empty header block the
    server sends before any data, so inserts were timed to the header;
  - the reply was recognised by the first byte of each read, and buffered clients read from the
    middle of packets, so a read starting with byte 2 was counted as an exception;
  - a query still open on a connection (its end not recognised) blocked the next query
    (`BPF_NOEXIST`): the next query was not counted, and the old one was closed by a later reply,
    reporting the connection's idle time as latency.

  A ClickHouse query now ends at EndOfStream (the last byte of a read that drained the socket)
  or at an Exception checked down to its `DB::` name, and a new Query packet replaces an open one
  on the same connection. Reads now record the size asked for (`read`, `recvfrom`).

## [1.7.0] — 2026-12-08

OOM stabilization, node-only mode, per-agent caps, a per-app eBPF L7 switch for apps that report
through OpenTelemetry, a log level filter, and node filesystem metrics (PRs #52 and #66). The root
cause analysis of the OOM kills is in [docs/RCA-NODE-AGENT-OOM.md](docs/RCA-NODE-AGENT-OOM.md);
they are **not** declared fixed until the soak/canary criteria in
[docs/SOAK-TEST.md](docs/SOAK-TEST.md) pass. On the DR cluster (4 nodes) this build ran 8 h with
no restarts at about 310 MiB per agent.

### Upgrade first
- **Set `CONTAINER_ALLOWLIST` to named workloads before upgrading, or the agent monitors no
  containers.** Without an allowlist, or with only catch-all patterns such as `.*`, `^/k8s/.*`,
  `^/k8s(-cronjob)?/` or `^/system\.slice/.*`, 1.7.0 runs in node-only mode: node metrics only,
  no container metrics, logs, traces or profiles. 1.5.0 and 1.6.x monitored every container
  without an allowlist. Example: `^/k8s/(prod|payments)/`. Check for `NODE-ONLY MODE` in the
  agent log or `node_agent_feature_enabled{feature="containers"} == 0` after the rollout.
- **`SCRAPE_INTERVAL` defaults to `20s`** (was `15s`). Set `SCRAPE_INTERVAL=15s` to keep the
  old rate.
- **At most 250 containers and 20,000 series per scrape** by default (`MAX_MONITORED_CONTAINERS`,
  `MAX_SERIES_PER_SCRAPE`); raise them on larger nodes.
- **pprof is no longer reachable on `--listen`.** Use `kubectl port-forward <pod> 10302` (the pod
  uses hostNetwork, so the listener is on the node's loopback) or set `PPROF_LISTEN` together
  with `PPROF_AUTH_TOKEN`.
- With systemd and L7, traces and logs on, give the agent at least `1G` (`--memory-max`): under
  400M it is OOM-killed at startup.

### Changed
- **Node-only mode replaces exiting over the container allowlist.** Without
  `CONTAINER_ALLOWLIST`, with an invalid pattern, or with a catch-all pattern (`.*`, `^/k8s/`,
  `^/k8s(-cronjob)?/`, `^/system\.slice/.*`, ...), the agent keeps running and sends node metrics
  only: no container metrics, logs, traces or profiles, and the eBPF tracer is not loaded. A
  pattern is a catch-all when it matches a made-up container ID no real workload has. The reason
  is logged as `NODE-ONLY MODE` and `node_agent_feature_enabled{feature="containers"}` is `0`.
  The shipped manifests use a placeholder allowlist to fill in, and `install.sh` warns instead of
  refusing.
- **Container allowlist in the manifests and installer.** The manifests use a placeholder
  allowlist to fill in and `install.sh` warns when none is set. See docs/DEPLOYMENT.md, step 5.
- **`SCRAPE_INTERVAL` now defaults to `20s`** (was `15s`): the agent gathers and sends its metrics
  every 20 s. Set `SCRAPE_INTERVAL=15s` to keep the old rate.
- **`MIN_CONTAINER_AGE`** behavior is now explicit: it gates metrics only (unchanged);
  `MIN_CONTAINER_AGE_APPLIES_TO=all` also drops logs and traces of young containers.

### Added
- **Caps per agent**: `MAX_MONITORED_CONTAINERS` (default `250`) and `MAX_SERIES_PER_SCRAPE`
  (default `20000`; the newest containers are dropped whole, so a burst of new pods can't push
  out the apps already monitored; node series are always kept). Counted in
  `node_agent_dropped_total{component="containers",reason="cap"}` (once per container turned away)
  and `{component="metrics",reason="series_cap"}` (per series dropped).
- **Per-app eBPF L7 switch** for apps that report through OpenTelemetry:
  `CODEXRAY_EBPF_L7=disabled` in the app's environment, or `L7_DISABLED_CONTAINERS` (regexes on
  container IDs) in the agent's. The container's outgoing L7 metrics and eBPF traces stop; TCP and
  DNS metrics and the calls its callers record stay. New gauge `container_ebpf_l7_disabled`.
- **Log level filter for exported logs** (`CONTAINER_LOG_MIN_LEVEL`, default `all`): with log
  collection on, export only lines at or above `debug`, `info`, `warning`, `error` or `critical`.
  `warning` exports warning, error and critical lines. Lines whose level cannot be detected are
  dropped unless `CONTAINER_LOG_KEEP_UNKNOWN_LEVEL=true`. Dropped lines are counted in
  `node_agent_dropped_total{component="logs",reason="below_min_level"|"unknown_level"}`. The level
  comes from the message text (`ERROR`, `level=warn`, glog `E1115`, etc.); for journald, the
  syslog priority is used when the text has none. Multiline messages (stack traces) keep the level
  of their first line. `container_log_messages_total` is not affected.
- **Adaptive trace sampling** (`TRACES_ADAPTIVE_SAMPLING_ENABLED`, default `false`): keeps every
  error span and every span longer than `TRACES_SLOW_THRESHOLD` (default `500ms`) and samples the
  rest at `TRACES_SAMPLING`. Decisions are counted in
  `node_agent_traces_sampling_decisions_total{decision,reason}`.
- **Telemetry settings:** `NODE_METRICS_ENABLED`, `CONTAINER_RESOURCE_METRICS_ENABLED`,
  `EBPF_L7_METRICS_ENABLED`, `EBPF_L7_TRACES_ENABLED`, `CONTAINER_LOG_COLLECTION_ENABLED`,
  `CONTAINER_LOG_PARSING_ENABLED`, `PROFILING_ENABLED`. Legacy `DISABLE_L7_TRACING` and
  `DISABLE_LOG_PARSING` keep their meaning (L7 metrics and traces off; log collection and parsing
  off) unless a new setting is set explicitly. Every category stays on by default, as before. See [docs/FEATURE-FLAGS.md](docs/FEATURE-FLAGS.md).
- **Self-observability:** Go runtime/process/cgroup-memory collectors and `node_agent_*`
  health metrics (active containers/processes/uprobes/log parsers, queue depth, perf lost
  samples, drops, export failures, profiling, spool size, feature state).
- **Diagnostics:** optional memory watchdog (`MEMORY_WATCHDOG_THRESHOLD[_RATIO]`), optional Go
  soft memory limit (`GO_MEMORY_LIMIT_RATIO`), and pprof on a separate listener with optional
  bearer token.
- **Node metrics:** `node_filesystem_*` (capacity, available, free, inodes, read-only; bind
  mounts de-duplicated; configurable exclusions; `NODE_FS_MAX_MOUNTS`), labelled
  `mountpoint`, `device`, `fstype` like node-exporter, and `node_load1` / `node_load5` /
  `node_load15`. On hosts that also run Codexray's node-exporter, run only one of the two for node
  metrics: the backend currently shows load twice for such a node.
- Soak-test workloads and scripts (`scripts/soak/`), deployment/canary/rollback guide.
- `L7_ACTUAL_DESTINATION` (`keep`), `L7_LATENCY_BUCKETS`, `DNS_MAX_DOMAINS_PER_CONTAINER` (500).
- Boolean flags accept `--flag=false` / `--flag=true`.
- Startup warnings for an `EPHEMERAL_PORT_RANGE` that covers service ports and an error for a
  `CGROUPFS_ROOT` that is not a cgroup filesystem.
- **systemd installer (`install.sh`)**:
  - `--binary PATH` installs a local binary.
  - `--memory-max` sets the service's `MemoryMax`, default `2G`, with `MemorySwapMax=0`.
  - The unit sets these defaults: `GO_MEMORY_LIMIT_RATIO=0.7` and `MEMORY_WATCHDOG_THRESHOLD_RATIO=0.8`, so the OOM safeguards work outside Kubernetes; `LISTEN=0.0.0.0:10300` (was `:80`); `PPROF_LISTEN=127.0.0.1:10302`; `WAL_DIR=/var/lib/codexray-node-agent` (was `/tmp`).
  - All current settings are passed through, including the switches, trace sampling, memory, StatsD and pprof settings.
  - Re-running the installer keeps the existing env file and only replaces the settings passed again. It used to delete the file, which dropped the API key and endpoint on upgrade.
  - Under a 400M cap with L7, traces and logs on, the agent is OOM-killed at startup: it peaks at about 513 MiB, about 232 MiB of that kernel memory, mostly eBPF maps. Use at least 1G when L7 is on.

### Removed
- The agent's own Go runtime, process and promhttp metrics (`go_*`, `process_*`, `promhttp_*`,
  about 50 series per agent) are no longer sent to the collector. They stay on the local
  `/metrics` endpoint; `node_agent_*` reports the agent's memory and CPU.

### Fixed
- **`CODEXRAY_*` switches on containers started after the agent.** The agent registers a
  container's first process at fork and read its switches then, before exec gave it the
  container's environment, so `CODEXRAY_EBPF_L7`, `CODEXRAY_EBPF_TRACES`,
  `CODEXRAY_EBPF_PROFILING` and `CODEXRAY_LOG_MONITORING` only worked for containers already
  running when the agent started. The environment is now re-read (at most once a second) until
  the process is 5s old; profiling re-reads it when it first profiles the process, and log
  parsers started before a `CODEXRAY_LOG_MONITORING=disabled` process was known are stopped.
- **Missing L7 requests and spans on short-lived connections.** Clients that open a new connection per request (Python urllib/requests without a session, curl, many scripts) lost most successful requests: about 5% of 2xx responses were recorded, against 95% of errors. Connection events and L7 events are read from different perf buffers. An L7 event could therefore be processed after the next connection had reused the same pid/fd, which failed the timestamp check, or before its own connection's open event.
  - Replaced connections are now indexed by pid/fd/timestamp.
  - Events that arrive early are held for up to 5 s (at most 1000 per container) and replayed when the connection opens.
  - Measured on a host with HTTP/1.0 traffic, one connection per request: 2xx capture went from about 5% to about 95% over a 3-minute window, and the remaining gap is within the load generator's 10 s count granularity. Slow-span capture now equals error capture, and 0 events were left unmatched.
  - New metric: `node_agent_l7_events_connection_match_total{result="current|matched_replaced|matched_deferred|unmatched"}`.
- **Profiler perf maps:** JIT perf maps (JVM/Node.js) were rewritten and fully re-parsed every
  minute for every profiled process. Unchanged maps are now reused, maps above
  `PROFILING_MAX_PERFMAP_SIZE` (64MB) are skipped, and `PROFILING_JVM_PERFMAP_DUMP_INTERVAL`
  is configurable.
- **Profiler symbolization:** MiniDebugInfo decompression is pre-sized and capped
  (`PROFILING_MAX_MINIDEBUGINFO_SIZE`); the per-file symbol-name cache is bounded; symbol cache
  size and keep-rounds are configurable.
- **Profiling target map:** no longer grows with process churn (reconciled every round). The
  JVM perf-map dump no longer runs under a lock, and the process handoff no longer blocks the
  eBPF event loop.
- **Go TLS uprobes:** attach no longer parses the whole ELF symbol table per process (measured:
  89MB/16ms per process for a 130MB binary). Results are cached per binary.
- **Uprobe races:** uprobe links attached concurrently with process exit are no longer leaked.
  PID reuse no longer orphans a process's uprobes.
- **logparser** (local fork): fixed a shutdown panic and goroutine leak, and capped the pattern
  table per source (`LOG_PATTERNS_MAX`, 512).
- **Shutdown hangs:** `TailReader.Stop` and the journald follower can no longer hang on a
  stopped consumer.
- **GPU usage:** aggregated across all processes of a container (previously only the last
  process counted).
- **Security:** pprof moved off the metrics listener to `127.0.0.1:10302` and no longer serves
  `/debug/pprof/cmdline`, which exposed `--api-key` arguments.

### Upgrade notes
- pprof is no longer reachable on `--listen`. Use `kubectl port-forward <pod> 10302` (the pod
  uses hostNetwork, so the listener is on the node's loopback) or set `PPROF_LISTEN` together
  with `PPROF_AUTH_TOKEN`.
- About 93 additional self-observability series per agent (histogram buckets included), plus 6 per filesystem and 3 for
  load average.

## [1.6.1] — 2026-11-30

A stray closing or opening template brace is now stripped from StatsD tags (DASH-017).

### Fixed
- **A brace with no partner is stripped from the edge of a tag key or value.** `_source:EPA_DVT},region:us}` now gives `source=EPA_DVT` and `region=us`; 1.6.0 kept the `}`. A brace that has a partner in the text stays, so `a{b}` and `{"a":1}` keep their inner braces.
- 1.6.0's entry named DASH-004; its tag cleanup is DASH-017.

## [1.6.0] — 2026-11-29

DogStatsD counters, timers and histograms are stored as Delta, so `increase` and `rate` read the right values, and template-style tags such as `{env}:{prod}` are cleaned (DASH-001, DASH-017, PR #61).

**Tag handling changes, check before upgrading:** client tags `le` and `quantile` are now dropped on every metric type, and tag keys lose leading and trailing underscores (`_env_` becomes `env`). Series that differed only by such a tag will merge, and a line sending both `env` and `_env_` is rejected. See Changed below.

### Added
- **Distributions (`d`) are accepted** and aggregated exactly like histograms, sample rate included.

### Changed
- **Client `le` and `quantile` tags are dropped on every metric type.** They previously rode onto a histogram's `_sum` and `_count`. On gauges, sets and counters too, series that differed only by such a tag now merge. The collector's four semantic labels (`__codexray_temporality__` and the others, in any spelling) are blocked the same way; other `codexray_*` tags are kept.
- **A tag named `label` is kept.** `label:x`, `_label_:x` and `{label}:x` all give `label=x`; before, `label` was the placeholder for an empty key and the line was rejected.
- **Template braces are stripped from tags:** one pair, only when a key or value both starts with `{` and ends with `}`. `{env}:{prod}` becomes `env=prod`; values such as `{"a":1}` lose only that outer pair.
- **Tag keys lose leading and trailing underscores** (`_env_` becomes `env`), in the parser, the tag policy and `--statsd-tag-key-blocklist` alike. Series of clients that sent such keys get new label names, and a line with both `env` and `_env_` is rejected as colliding, like any other normalized collision.

### Fixed
- **Counters, timers, histograms and distributions are sent as Delta.** Each flush window is a fresh per-window value; the collector used to read the `_count`/`_bucket`/`_sum` suffixes as Cumulative. Every such series now carries `__codexray_temporality__=Delta`, `__codexray_metric_type__` (`Sum` or `Histogram`), `__codexray_is_monotonic__=true` and `__codexray_start_unix_milli__` (the window start). Counters stay monotonic even after a negative increment: each window is still an additive total, and the query service reads a non-monotonic Sum as a gauge.
- **Memory accounting** counts the semantic labels each flushed series carries.

## [1.5.0] — 2026-11-24

Agent uptime for the Node page, crash reports, and metrics that keep flowing when the spool can't be written (release 24-11-26, PR #56).

**Reverts the required container allowlist from 1.4.0 / 1.4.1** (PR #50), which caused an incident at a customer: an agent started without `--container-allowlist` / `CONTAINER_ALLOWLIST` exited at startup. The allowlist is optional again, as in 1.3.1.

### Reverted
- **`--container-allowlist` / `CONTAINER_ALLOWLIST` is optional again.** With no allowlist every container is monitored, as before 1.4.0; a set allowlist still limits monitoring to the containers it matches, and `--container-denylist` is unchanged. The startup check that exited on a missing, empty or wildcard allowlist is removed.

### Added
- **Uptime metric:** time since the agent started. The node list's Status uses it.
- **Crash reports:** a fatal crash is written to `crash.log` in `WAL_DIR`, and an `agent.running` marker tells a crash from a kill (SIGKILL, OOM kill, reboot). On start the agent logs how the previous run ended and reports it as a metric (0 clean, 1 crashed, 2 killed).
- **`--l7-events-buffer-pages` / `L7_EVENTS_BUFFER_PAGES`** (default `128`): per-CPU size of the L7 events perf buffer in memory pages. Raise it when the agent logs `l7_events lost samples`.
- **Logging configuration**, with tests.

### Changed
- **Metrics keep flowing on a full disk:** payloads are kept in memory, oldest first, while the spool can't be written, and moved to the spool once it recovers. The spool's health is reported.
- **Rejected spool files are quarantined** in `WAL_DIR/quarantine/` (capped at 50 MB) so the files after them are sent.
- **HTTP 404** from the collector ("project not found") is retried like 401/403.

### Notes
- `WAL_DIR` (default `/tmp/Codexray-node-agent`) must be writable; it now also holds `crash.log`, `agent.running` and `quarantine/`. On rollback these files are harmless and can be deleted.

## [1.4.1] — 2026-10-29

### Changed
- The container allowlist check now rejects only a missing allowlist, empty
  entries and `*`. Any other regex, including `.*`, is accepted.

## [1.4.0] — 2026-10-29

### Changed
- **Breaking:** `--container-allowlist` / `CONTAINER_ALLOWLIST` is now required.
  The agent exits at startup when it is missing, contains an empty entry, or is
  a wildcard (`*`, `.*`, `.+`, `^.*$`, `^.+$`). Patterns are trimmed of
  surrounding whitespace.

## [1.3.1] — 2026-09-23

Fixes the release mismatch between the Helm chart's StatsD configuration and
the node-agent image. The agent now uses StatsD names as the canonical
configuration interface while continuing to accept the previous DogStatsD
names for backward compatibility.

### Fixed
- Register `--statsd-*` flags and `STATSD_*` environment variables so the
  Helm chart can start the receiver successfully.
- Preserve compatibility with `--dogstatsd-*` flags and `DOGSTATSD_*`
  environment variables. Canonical StatsD environment variables take
  precedence when both are provided.
- Update the Docker Compose example and release documentation to use the
  canonical StatsD names.

## [1.3.0] — 2026-09-22

Adds an optional node-local DogStatsD/StatsD UDP receiver for application
metrics ([#42](https://github.com/Codifinary/codexray-node-agent/pull/42),
[#44](https://github.com/Codifinary/codexray-node-agent/pull/44),
[#45](https://github.com/Codifinary/codexray-node-agent/pull/45)).

### Added
- **StatsD/DogStatsD receiver** (`--statsd-enabled` / `STATSD_ENABLED`,
  disabled by default; listens on `--statsd-listen`, default
  `0.0.0.0:8125/udp`). Applications send UDP metrics to the node agent, which
  aggregates them into Prometheus remote-write series and ships them with the
  agent's own credentials, so applications never need the CodeXRay API key.
  ([dogstatsd/](dogstatsd/))
  - Supports counters (`c`), absolute and relative gauges (`g`), timers
    (`ms`), histograms (`h`), bounded sets (`s`), sample rates for
    counters/timers/histograms, DogStatsD tags, and newline-separated
    datagrams. Events, service checks, and distributions are not supported.
  - Every accepted series carries `is_custom="true"`. Application tags cannot
    override agent identity labels (`instance`, `job`, `machine_id`,
    `system_uuid`); a `statsd_type` tag is discarded.
  - Independent custom-metric spool (default `$WAL_DIR/custom-metrics-spool`,
    `250MB`, `24h` max age) with its own retry loop, so custom traffic cannot
    evict the node-telemetry spool. `401`/`403` responses keep payloads spooled
    for replay after key rotation; other permanent `4xx` payloads are
    quarantined; `408`/`429`/`5xx` retry with bounded exponential backoff.
  - Safeguards: source-CIDR allowlist (private ranges and loopback by default),
    per-node byte and event rate limits, packet queue caps, tag count and length
    limits, a tag-key blocklist (`user_id,request_id,session_id,trace_id`),
    per-metric and global active-series caps with TTL, and an aggregation memory
    cap.
  - All limits are configurable via `--statsd-*` flags or matching
    `STATSD_*` environment variables. Legacy `--dogstatsd-*` flags and
    `DOGSTATSD_*` variables remain compatible. See the README for the full list.
- **`/healthz` and `/readyz` endpoints.** `/readyz` returns `503` when the
  DogStatsD receiver or pipeline is unhealthy, including sustained queue/spool
  saturation (≥ `STATSD_SATURATION_THRESHOLD`, default `0.8`, for
  `STATSD_SATURATION_DURATION`, default `5m`).
- **Graceful shutdown** on `SIGINT`/`SIGTERM`: the HTTP server shuts down, UDP
  intake stops, queued packets drain for up to
  `STATSD_SHUTDOWN_DRAIN_TIMEOUT` (default `10s`), then the custom spool is
  flushed to disk.
- [`docker-compose.statsd.yml`](docker-compose.statsd.yml) for running a
  StatsD-enabled test image on a Linux host.

### Changed
- **Build image**: the Dockerfile builder stage moved from `debian:bullseye` to
  `registry.access.redhat.com/ubi9/ubi` and downloads the Go toolchain for
  `TARGETARCH`, so multi-arch builds require BuildKit/buildx. The runtime image
  now declares `EXPOSE 10300/tcp` and `EXPOSE 8125/udp`. ([Dockerfile](Dockerfile))
- An explicit `--listen` / `LISTEN` is now respected when a collector endpoint
  is configured; previously it was always forced to `127.0.0.1:10300`.
  ([flags/flags.go](flags/flags.go))

### Upgrade notes
- No behavior change unless `--statsd-enabled` is set. When enabled, the
  agent requires `--collector-endpoint` or `--metrics-endpoint`, and pods must
  expose UDP `8125` (for example via `status.hostIP`). `STATSD_ADDR` is a UDP
  `host:port`, not an HTTP URL.
- Deployments that set `LISTEN` alongside a collector endpoint will now bind to
  that address instead of `127.0.0.1:10300`.

## [1.2.4] — 2026-06-16

Security-only release. Bumps the Go toolchain to its latest stable major to
clear the HIGH-severity Go stdlib CVEs flagged in the client's 2026-06-12
Black Duck review. No functional or API changes.

### Security
- **Go toolchain**: `1.25.11` → `1.26.4` — clears the remaining Go stdlib
  HIGH CVEs (HTML/URL handling, HTTP/2 DoS, path-traversal, checksum-bypass).
  Go 1.26.4 was released June 2026 and is the current stable major.
  ([Dockerfile](Dockerfile))

### Notes
- The other 3 HIGH-severity items the client requested (glibc 2.34 → 2.39,
  libcap 2.48 → 2.69, XZ Utils 5.2.5 → 5.6.2) are shipped exclusively by
  Red Hat as part of UBI 9. Upgrading them requires switching the base image
  to UBI 10 (`ubi10-minimal`), which raises the CPU baseline from x86-64-v2
  to x86-64-v3. After internal review of the trade-offs (customer hardware
  compatibility, CGO library re-validation, deployment risk), we have
  elected to stay on UBI 9 for this release and rely on Red Hat upstream
  patches for those three packages.

## [1.2.3] — 2026-06-13

Security-only release. Addresses HIGH-severity findings reported in the Black
Duck scan dated 2026-06-12 by bumping Go-side dependencies to their latest
patched releases. No functional or API changes.

### Security
- **Go toolchain**: `1.25.10` → `1.25.11` — clears 9 stdlib HIGH CVEs reported
  by Black Duck (xss-via-URL-escaping, DoS, path-traversal, checksum-bypass).
  ([Dockerfile](Dockerfile))
- **`github.com/cilium/cilium`**: `v1.17.2` → `v1.17.16` — clears
  CVE-2026-41520 (HIGH) and 1 transitive MEDIUM. Patch-only bump within the
  1.17.x line; API-compatible. ([go.mod](go.mod))
- **`go.mongodb.org/mongo-driver`**: `v1.14.0` → `v1.17.9` — clears 1 HIGH
  (heap out-of-bounds read). ([go.mod](go.mod))
- **`golang.org/x/net`**: `v0.55.0` → `v0.56.0` — clears 4 HIGH DoS findings
  (HTML parser, HTTP/2 server, net validation). ([go.mod](go.mod))
- **`github.com/ulikunitz/xz`**: `v0.5.12` → `v0.5.15` — clears 1 MEDIUM
  (CVE-2025-58058). Indirect dependency. ([go.mod](go.mod))

### Notes
- Trivy scan on the resulting image reports **0 CRITICAL / 0 HIGH / 30 MEDIUM
  / 18 LOW** — every remaining item is a Red Hat UBI base-OS package marked
  `affected` or `will_not_fix` upstream by Red Hat and cannot be removed
  without breaking the container runtime.
- Verified against staging Kubernetes (10.10.11.60) — DaemonSet rollout
  clean, eBPF tracking active, remote-write to collector working.

## [1.2.2] — 2026-05-30

### Added
- `--min-container-age` / `MIN_CONTAINER_AGE` (default `30s`): suppresses metric emission for containers younger than the configured threshold, reducing high-cardinality series from short-lived job/cronjob pods. Ported from upstream coroot-node-agent; the gate falls back to the cgroup directory mtime when taskstats hasn't populated `startedAt`, so containers whose initial taskstats lookup failed (PID-vs-TGID races, restricted netlink caps, missing `CONFIG_TASKSTATS_NETLINK`) still emit metrics instead of being permanently filtered.
- `--instrumentation-delay` / `INSTRUMENTATION_DELAY` (default `30s`): delays attaching language-runtime probes (Python GIL, Node.js event loop, etc.) to newly started processes, avoiding probe churn on processes that exit during startup. Ported from upstream coroot-node-agent.

### Upgrade notes
- The `30s` defaults change behavior for existing deployments: containers younger than 30s will be suppressed from metric output, and language-runtime probes attach 30s after process start. Set either flag (or env var) to `0` to restore pre-1.2.1 behavior.

## [1.2.0] — 2026-05-28

### Added
- Integrated eBPF-based Python profiling engine and symbolication utilities ([eead3e7](https://github.com/Codifinary/codexray-node-agent/commit/eead3e7)).

### Changed
- Relicensed to **AGPL-3.0** while preserving the upstream Apache-2.0 attribution from `coroot-node-agent` ([#36](https://github.com/Codifinary/codexray-node-agent/pull/36), [#35](https://github.com/Codifinary/codexray-node-agent/pull/35)).
- Added AGPL-3.0 license metadata labels to the Docker image.

### Security
- Additional CVE remediation pass on top of v1.1.0 ([#33](https://github.com/Codifinary/codexray-node-agent/pull/33)).

## [1.1.0] — 2026-05-25

### Added
- Optional GPU support for the node agent ([#24](https://github.com/Codifinary/codexray-node-agent/pull/24)).

### Security
- Resolved Black Duck security findings with an overall 85% reduction in flagged components ([#31](https://github.com/Codifinary/codexray-node-agent/pull/31)).
- Vendored `prometheus/util/fmtutil` into `internal/prom` shim to remove vulnerable transitive dependency.
- Marked vendored prom shim and auto-generated files as `linguist-vendored` / `linguist-generated` so Black Duck and language stats ignore them.

### Changed
- Updated copyright headers across the project to **Codexray** and added supporting legal documentation (`LICENSE`, `LICENSING.md`, `NOTICE`) ([#28](https://github.com/Codifinary/codexray-node-agent/pull/28)).

### Docs
- Added `MEMORY_LEAK_INVESTIGATION.md` documenting uprobe-attachment memory growth investigation.
- Removed obsolete agent settings file.

### Reverted
- Reverted `feat: implement symbol caching to reduce memory consumption during uprobe attachment` (2e8aa9f) — landed in error and rolled back pending further investigation.

## [1.0.5] — 2026-01-06

### Changed
- Improved version handling in the CD workflow and updated the GitHub Release action ([#22](https://github.com/Codifinary/codexray-node-agent/pull/22)).
- Streamlined CI workflow by removing redundant step IDs and enhancing summary generation ([#20](https://github.com/Codifinary/codexray-node-agent/pull/20)).
- Enhanced CI summary with detailed job status and overall outcome.
- Simplified CI and CD workflows by removing redundant `check-ci` jobs and improving error handling.

## [1.0.0] — 2026-01-03

### Fixed
- Fixed duplicate permission error in workflows ([#17](https://github.com/Codifinary/codexray-node-agent/pull/17)).
- Fixed CI status check errors that were blocking CD runs ([#12](https://github.com/Codifinary/codexray-node-agent/pull/12)).

### Changed
- Updated CD to verify CI status check before running.
- Added explicit token to checkout steps across all workflows.
- Added release and develop branch CD pipelines.

---

_The entries below predate the adoption of Semantic Versioning and are kept as a historical record, grouped by merge date._

## [2025-12-18] — CI/CD Pipeline

### Added
- Created CI and CD pipelines ([#9](https://github.com/Codifinary/codexray-node-agent/pull/9)).
- Added CI status check before running CD ([#10](https://github.com/Codifinary/codexray-node-agent/pull/10)).

### Fixed
- Fixed image-name error.
- Corrected commit-tag used for the Docker image.

## [2025-12-16] — Application Updates

### Changed
- Refactored application-type detection to simplify return values for CodexRay editions ([#8](https://github.com/Codifinary/codexray-node-agent/pull/8)).
- Updated `Dockerfile` and both workflow files to handle Git authentication during Docker builds.
- Updated agent and authentication format for private-repo access.
- Added credential helper and PAT-based authentication for private repositories.

### Fixed
- Fixed GPU-module import bug.
- Added retries to resolve transient network errors during builds.

## [2025-08-19] — Naming & CI/CD

### Changed
- Resolved naming issues and updated CI/CD ([#7](https://github.com/Codifinary/codexray-node-agent/pull/7)).

### Reverted
- Reverted "Fix/modify name" ([#6](https://github.com/Codifinary/codexray-node-agent/pull/6)).

## [2025-06-11] — Domain & Naming

### Changed
- Changed domain to `.io` ([#5](https://github.com/Codifinary/codexray-node-agent/pull/5)).
- Fixed agent name in OpenTelemetry exporter configuration.

## [2025-02-21] — Release Pipeline Polish

### Changed
- Changed release name used for the Docker image ([#4](https://github.com/Codifinary/codexray-node-agent/pull/4)).
- Added systemd header file in workflow ([#3](https://github.com/Codifinary/codexray-node-agent/pull/3)).
- Bumped artifact action version to v4 ([#2](https://github.com/Codifinary/codexray-node-agent/pull/2)).
- Fixed Dockerfile and `install.sh` per code review ([#1](https://github.com/Codifinary/codexray-node-agent/pull/1)).

## [2025-02-20] — Module Rename

### Changed
- Renamed Go module to Codexray.
- Updated Dockerfile and `install.sh` for the new module path.
- Reworked CI/CD configuration to match.

## [2025-02-01] — Build & Release Infrastructure

### Added
- New workflows to build and replace with Codexray binaries.
- Standalone registry support.

### Changed
- Multiple iterations updating the container registry and `build-push-image.yaml` workflow.

## [2025-01-30] — Initial CI/CD

### Added
- Initial `build-push-image.yaml` workflow and `Dockerfile` updates.

### Removed
- Removed legacy `ci.yml` and `release.yml` workflows superseded by the new pipeline.

## [2025-01-12] — Initial Release

### Added
- Initial commit of the Codexray Node Agent.
