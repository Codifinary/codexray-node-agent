#define PROTOCOL_UNKNOWN     0
#define PROTOCOL_HTTP	     1
#define PROTOCOL_POSTGRES    2
#define PROTOCOL_REDIS	     3
#define PROTOCOL_MEMCACHED   4
#define PROTOCOL_MYSQL       5
#define PROTOCOL_MONGO       6
#define PROTOCOL_KAFKA       7
#define PROTOCOL_CASSANDRA   8
#define PROTOCOL_RABBITMQ    9
#define PROTOCOL_NATS       10
#define PROTOCOL_HTTP2	    11
#define PROTOCOL_DUBBO2     12
#define PROTOCOL_DNS        13
#define PROTOCOL_CLICKHOUSE 14
#define PROTOCOL_ZOOKEEPER  15
#define PROTOCOL_FOUNDATIONDB 16

#define STATUS_UNKNOWN  0
#define STATUS_OK       200
#define STATUS_FAILED   500

#define METHOD_UNKNOWN              0
#define METHOD_PRODUCE              1
#define METHOD_CONSUME              2
#define METHOD_STATEMENT_PREPARE    3
#define METHOD_STATEMENT_CLOSE      4
#define METHOD_HTTP2_CLIENT_FRAMES  5
#define METHOD_HTTP2_SERVER_FRAMES  6

#define TRUNCATE_PAYLOAD_SIZE(size) ({                                  \
    size = MIN(size, MAX_PAYLOAD_SIZE-1);                               \
    asm volatile ("%0 &= %1" : "+r"(size) : "i"(MAX_PAYLOAD_SIZE-1));   \
})
#define COPY_PAYLOAD(dst, size, src) ({     \
    TRUNCATE_PAYLOAD_SIZE(size);            \
    if (bpf_probe_read(dst, size, src)) {   \
        return 0;                           \
    }                                       \
})

// Whether a check for protocol p runs on a connection whose confirmed protocol is pinned.
// An HTTP/1 connection may upgrade to HTTP/2 (h2c).
#define L7_ALLOWED(pinned, p) ((pinned) == PROTOCOL_UNKNOWN || (pinned) == (p) || \
                               ((pinned) == PROTOCOL_HTTP && (p) == PROTOCOL_HTTP2))

#define IOVEC_BUF_SIZE MAX_PAYLOAD_SIZE * 2  // must be double of MAX_PAYLOAD_SIZE
#define MAX_IOVEC_SIZE 32

// The last bytes of a read that drained the socket: it returned less than was asked for, or the
// size asked for is unknown (readv, recvmsg, TLS). A reply that ends with a known trailer
// (Postgres ReadyForQuery, CRLF, a MySQL EOF packet, ClickHouse EndOfStream) can only end in
// such a read. end is the number of bytes held (up to 16), 0 if unknown.
struct read_tail {
    __u8 b[16];
    __u32 end;
};
// The i-th byte from the end of the read, i = 1..end.
#define TAIL_AT(t, i) ((t)->b[((t)->end - (i)) & 15])

#include "http.c"
#include "postgres.c"
#include "redis.c"
#include "memcached.c"
#include "mysql.c"
#include "mongo.c"
#include "kafka.c"
#include "cassandra.c"
#include "rabbitmq.c"
#include "nats.c"
#include "http2.c"
#include "dubbo2.c"
#include "dns.c"
#include "clickhouse.c"
#include "zookeeper.c"
#include "foundationdb.c"

struct l7_event {
    __u64 fd;
    __u64 connection_timestamp;
    __u32 pid;
    __s32 status;
    __u64 duration;
    __u8 protocol;
    __u8 method;
    __u16 padding;
    __u32 statement_id;
    __u64 payload_size;
    char payload[MAX_PAYLOAD_SIZE];
};

struct {
     __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
     __type(key, int);
     __type(value, struct l7_event);
     __uint(max_entries, 1);
} l7_event_heap SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(int));
    __uint(value_size, sizeof(int));
} l7_events SEC(".maps");

struct read_args {
    __u64 fd;
    char* buf;
    __u64* ret;
    __u64 iovlen;
    __u64 count; // bytes the caller asked for; 0 when unknown (readv, recvmsg, TLS)
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(struct read_args));
    __uint(max_entries, 10240);
} active_reads SEC(".maps");

struct {
     __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
     __type(key, int);
     __type(value, struct l7_request);
     __uint(max_entries, 1);
} l7_request_heap SEC(".maps");

struct {
     __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
     __type(key, int);
     __type(value, char[IOVEC_BUF_SIZE]);
     __uint(max_entries, 1);
} iovec_buf_heap SEC(".maps");

struct trace_event_raw_sys_enter_rw__stub {
    __u64 unused;
    __u64 unused2;
    __u64 fd;
    char* buf;
    __u64 size;
};

struct iovec {
    char* buf;
    __u64 size;
};

struct user_msghdr {
	void *msg_name;
	int msg_namelen;
	struct iovec *msg_iov;
	__u64 msg_iovlen;
	void *msg_control;
    __u64 msg_controllen;
    __u32 msg_flags;
};

// l7_config[0] is set to 1 by the tracer when L7 metrics and traces are both off. The read
// and write programs then only count connection bytes (container_net_tcp_bytes_*_total) and
// return: no request is parsed, kept or sent to userspace.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
    __uint(max_entries, 1);
} l7_config SEC(".maps");

static inline __attribute__((__always_inline__))
int l7_bytes_only() {
    __u32 zero = 0;
    __u32 *v = bpf_map_lookup_elem(&l7_config, &zero);
    return v && *v;
}

static inline __attribute__((__always_inline__))
void send_event(void *ctx, struct l7_event *e, struct connection_id cid, struct connection *conn) {
    e->connection_timestamp = conn->timestamp;
    e->fd = cid.fd;
    e->pid = cid.pid;
    bpf_perf_event_output(ctx, &l7_events, BPF_F_CURRENT_CPU, e, sizeof(*e));
}

static inline __attribute__((__always_inline__))
__u64 read_iovec(char *iovec, __u64 iovlen, __u64 ret, char *buf, __u64 *total_size) {
    struct iovec iov = {};
    __u64 max = (ret) ? MIN(ret, MAX_PAYLOAD_SIZE) : MAX_PAYLOAD_SIZE;
    __u64 offset = 0;
    __u64 size = 0;
    #pragma unroll
    for (int i = 0; i < MAX_IOVEC_SIZE; i++) {
        if (i >= iovlen) {
            break;
        }
        if (bpf_probe_read(&iov, sizeof(iov), (void *)(iovec+i*sizeof(iov)))) {
            return 0;
        }
        if (iov.size <= 0) {
            continue;
        }
        *total_size += iov.size;
        if (offset < max) {
            size = MIN(iov.size, max-offset);
            TRUNCATE_PAYLOAD_SIZE(size);
            TRUNCATE_PAYLOAD_SIZE(offset);
            if (bpf_probe_read(buf + offset, size, (void *)iov.buf)) {
                return 0;
            }
            offset += size;
        }
    }
    return offset;
}

static inline __attribute__((__always_inline__))
int trace_enter_write(void *ctx, __u64 fd, __u16 is_tls, char *buf, __u64 size, __u64 iovlen) {
    __u64 id = bpf_get_current_pid_tgid();
    __u32 zero = 0;
    struct connection_id cid = {};
    cid.pid = id >> 32;
    cid.fd = fd;
    __u64 total_size = size;

    struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
    if (!conn) {
        return 0;
    }

    char* payload = buf;
    if (iovlen) {
        payload = bpf_map_lookup_elem(&iovec_buf_heap, &zero);
        if (!payload) {
            return 0;
        }
        total_size = 0;
        size = read_iovec(buf, iovlen, 0, payload, &total_size);
    }
    if (!size) {
        return 0;
    }

    if (!is_tls) {
        __sync_fetch_and_add(&conn->bytes_sent, total_size);
    }
    if (l7_bytes_only()) {
        return 0;
    }

    struct l7_request *req = bpf_map_lookup_elem(&l7_request_heap, &zero);
    if (!req) {
        return 0;
    }
    req->protocol = PROTOCOL_UNKNOWN;
    req->partial = 0;
    req->request_id = 0;
    req->ns = 0;
    req->payload_size = size;
    struct l7_request_key k = {};
    k.pid = cid.pid;
    k.fd = cid.fd;
    k.is_tls = is_tls;
    k.stream_id = -1;

    // Once a protocol is confirmed on the connection (see struct connection), only it is looked
    // for: every write used to run the whole chain below, so a Kafka or ClickHouse write that
    // also fit an earlier check (HTTP/2, ZooKeeper) was reported as that protocol.
    __u8 pinned = conn->protocol[is_tls ? 1 : 0];

    if (L7_ALLOWED(pinned, PROTOCOL_HTTP) && is_http_request(payload)) {
        req->protocol = PROTOCOL_HTTP;
    } else if (L7_ALLOWED(pinned, PROTOCOL_POSTGRES) && is_postgres_query(payload, size, &req->request_type)) {
        if (req->request_type == POSTGRES_FRAME_CLOSE) {
            struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
            if (!e) {
                return 0;
            }
            e->protocol = PROTOCOL_POSTGRES;
            e->method = METHOD_STATEMENT_CLOSE;
            e->payload_size = size;
            COPY_PAYLOAD(e->payload, size, payload);
            send_event(ctx, e, cid, conn);
            return 0;
        }
        req->protocol = PROTOCOL_POSTGRES;
    } else if (L7_ALLOWED(pinned, PROTOCOL_REDIS) && is_redis_query(payload, size)) {
        req->protocol = PROTOCOL_REDIS;
    } else if (L7_ALLOWED(pinned, PROTOCOL_MEMCACHED) && is_memcached_query(payload, size)) {
        req->protocol = PROTOCOL_MEMCACHED;
    } else if (L7_ALLOWED(pinned, PROTOCOL_MYSQL) && is_mysql_query(payload, size, &req->request_type)) {
        if (req->request_type == MYSQL_COM_STMT_CLOSE) {
            struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
            if (!e) {
                return 0;
            }
            e->protocol = PROTOCOL_MYSQL;
            e->method = METHOD_STATEMENT_CLOSE;
            e->payload_size = size;
            COPY_PAYLOAD(e->payload, size, payload);
            send_event(ctx, e, cid, conn);
            return 0;
        }
        req->protocol = PROTOCOL_MYSQL;
    } else if (L7_ALLOWED(pinned, PROTOCOL_MONGO) && is_mongo_query(payload, size)) {
        req->protocol = PROTOCOL_MONGO;
    } else if (L7_ALLOWED(pinned, PROTOCOL_RABBITMQ) && is_rabbitmq_produce(payload, size)) {
        struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
        if (!e) {
            return 0;
        }
        e->protocol = PROTOCOL_RABBITMQ;
        e->method = METHOD_PRODUCE;
        send_event(ctx, e, cid, conn);
        return 0;
    } else if (L7_ALLOWED(pinned, PROTOCOL_NATS) && nats_method(payload, size) == METHOD_PRODUCE) {
        struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
        if (!e) {
            return 0;
        }
        e->protocol = PROTOCOL_NATS;
        e->method = METHOD_PRODUCE;
        send_event(ctx, e, cid, conn);
        return 0;
    } else if (L7_ALLOWED(pinned, PROTOCOL_CASSANDRA) && is_cassandra_request(payload, size, &k.stream_id)) {
        req->protocol = PROTOCOL_CASSANDRA;
    } else if (L7_ALLOWED(pinned, PROTOCOL_CLICKHOUSE) && is_clickhouse_query(payload, size)) {
        req->protocol = PROTOCOL_CLICKHOUSE;
    } else if (L7_ALLOWED(pinned, PROTOCOL_KAFKA) && is_kafka_request(payload, size, &req->request_id)) {
        // Before HTTP/2 and ZooKeeper: both checks also pass some Kafka requests.
        req->protocol = PROTOCOL_KAFKA;
        k.stream_id = KAFKA_STREAM_ID(req->request_id);
    } else if (L7_ALLOWED(pinned, PROTOCOL_HTTP2) && looks_like_http2_frame(payload, size, METHOD_HTTP2_CLIENT_FRAMES)) {
        struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
        if (!e) {
            return 0;
        }
        e->protocol = PROTOCOL_HTTP2;
        e->method = METHOD_HTTP2_CLIENT_FRAMES;
        e->duration = bpf_ktime_get_ns();
        e->payload_size = size;
        COPY_PAYLOAD(e->payload, size, payload);
        send_event(ctx, e, cid, conn);
        return 0;
    } else if (L7_ALLOWED(pinned, PROTOCOL_ZOOKEEPER) && is_zk_request(payload, total_size)) {
        req->protocol = PROTOCOL_ZOOKEEPER;
    } else if (L7_ALLOWED(pinned, PROTOCOL_DUBBO2) && is_dubbo2_request(payload, size)) {
        req->protocol = PROTOCOL_DUBBO2;
    } else if (L7_ALLOWED(pinned, PROTOCOL_DNS) && is_dns_request(payload, size, &k.stream_id)) {
        req->protocol = PROTOCOL_DNS;
    } else if (L7_ALLOWED(pinned, PROTOCOL_DNS) && dns_tcp_length_fits(payload, size, 0) &&
               is_dns_request(payload + DNS_TCP_LENGTH_SIZE, size - DNS_TCP_LENGTH_SIZE, &k.stream_id)) {
        req->protocol = PROTOCOL_DNS;
        req->partial = 1; // over TCP: the reply has the length prefix too
        payload += DNS_TCP_LENGTH_SIZE;
        size -= DNS_TCP_LENGTH_SIZE;
    } else if (L7_ALLOWED(pinned, PROTOCOL_FOUNDATIONDB) && is_foundationdb_request(payload, size)) {
        req->protocol = PROTOCOL_FOUNDATIONDB;
    }

    if (req->protocol == PROTOCOL_UNKNOWN) {
        return 0;
    }
    if (req->ns == 0) {
        req->ns = bpf_ktime_get_ns();
    }
    COPY_PAYLOAD(req->payload, size, payload);
    // These protocols run one exchange at a time on a connection, so a new request means the
    // previous one is over even if the end of its reply was not seen (its last read filled the
    // buffer exactly). Keeping the old entry (BPF_NOEXIST) would drop the new request and later
    // close the old one with the new request's reply, reporting idle time as latency.
    __u64 flags = BPF_NOEXIST;
    if (req->protocol == PROTOCOL_CLICKHOUSE || req->protocol == PROTOCOL_POSTGRES || req->protocol == PROTOCOL_MYSQL ||
        req->protocol == PROTOCOL_REDIS || req->protocol == PROTOCOL_MEMCACHED) {
        flags = BPF_ANY;
    }
    bpf_map_update_elem(&active_l7_requests, &k, req, flags);
    return 0;
}

static inline __attribute__((__always_inline__))
int trace_enter_read_sized(__u64 id, __u32 pid, __u64 fd, char *buf, __u64 *ret, __u64 iovlen, __u64 count) {
    struct connection_id cid = {};
    cid.pid = pid;
    cid.fd = fd;

    struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
    if (!conn) {
        return 0;
    }

    struct read_args args = {};
    args.fd = fd;
    args.buf = buf;
    args.ret = ret;
    args.iovlen = iovlen;
    args.count = count;
    bpf_map_update_elem(&active_reads, &id, &args, BPF_ANY);
    return 0;
}

static inline __attribute__((__always_inline__))
int trace_enter_read(__u64 id, __u32 pid, __u64 fd, char *buf, __u64 *ret, __u64 iovlen) {
    return trace_enter_read_sized(id, pid, fd, buf, ret, iovlen, 0);
}

static inline __attribute__((__always_inline__))
int trace_exit_read(void *ctx, __u64 id, __u32 pid, __u16 is_tls, long int ret) {
    struct read_args *args = bpf_map_lookup_elem(&active_reads, &id);
    if (!args) {
        return 0;
    }
    struct connection_id cid = {};
    cid.pid = pid;
    cid.fd = args->fd;
    struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
    if (!conn) {
        bpf_map_delete_elem(&active_reads, &id);
        return 0;
    }
    struct l7_request_key k = {};
    k.pid = cid.pid;
    k.fd = cid.fd;
    k.is_tls = is_tls;
    k.stream_id = -1;

    __u64 requested = args->count;
    char *read_buf = args->buf;
    __u64 iovlen = args->iovlen;
    bpf_map_delete_elem(&active_reads, &id);

    if (ret <= 0) {
        return 0;
    }
    if (args->ret) {
        if (bpf_probe_read(&ret, sizeof(ret), (void*)args->ret)) {
            return 0;
        };
        if (ret <= 0) {
            return 0;
        }
    }
    __u64 read_size = ret;
    __u64 total_size = ret;
    int zero = 0;
    char* payload = args->buf;
    if (args->iovlen) {
        payload = bpf_map_lookup_elem(&iovec_buf_heap, &zero);
        if (!payload) {
            return 0;
        }
        total_size = 0;
        ret = read_iovec(args->buf, args->iovlen, ret, payload, &total_size);
        if (!ret) {
            return 0;
        }
    }

    if (!is_tls) {
        __sync_fetch_and_add(&conn->bytes_received, total_size);
    }
    if (l7_bytes_only()) {
        return 0;
    }

    struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
    if (!e) {
        return 0;
    }
    e->protocol = PROTOCOL_UNKNOWN;
    e->status = STATUS_UNKNOWN;
    e->method = METHOD_UNKNOWN;
    e->statement_id = 0;
    e->payload_size = 0;

    __u8 pinned = conn->protocol[is_tls ? 1 : 0];

    struct read_tail tail = {};
    if (!requested || read_size < requested) {
        char *src = 0;
        if (!iovlen) {
            src = read_buf;
        } else if (read_size <= MAX_PAYLOAD_SIZE) { // the copy holds the whole read
            src = payload;
        }
        if (src && read_size >= sizeof(tail.b)) {
            __u64 off = read_size - sizeof(tail.b);
            if (iovlen) {
                off &= MAX_PAYLOAD_SIZE - 1;
            }
            if (!bpf_probe_read(tail.b, sizeof(tail.b), src + off)) {
                tail.end = sizeof(tail.b);
            }
        } else if (src) { // a short read: its bytes are at the start (the rest is not used)
            if (!bpf_probe_read(tail.b, sizeof(tail.b), src)) {
                tail.end = read_size;
            }
        }
    }

    if (L7_ALLOWED(pinned, PROTOCOL_RABBITMQ) && is_rabbitmq_consume(payload, ret)) {
        e->protocol = PROTOCOL_RABBITMQ;
        e->method = METHOD_CONSUME;
        send_event(ctx, e, cid, conn);
        return 0;
    }
    if (L7_ALLOWED(pinned, PROTOCOL_NATS) && nats_method(payload, ret) == METHOD_CONSUME) {
        e->protocol = PROTOCOL_NATS;
        e->method = METHOD_CONSUME;
        send_event(ctx, e, cid, conn);
        return 0;
    }

    struct l7_request *req = bpf_map_lookup_elem(&active_l7_requests, &k);
    int response = 0;
    if (!req) {
        __s32 correlation_id = 0;
        if (L7_ALLOWED(pinned, PROTOCOL_KAFKA) && kafka_response_header(payload, ret, &correlation_id)) {
            // A read may hold several responses: follow them (up to 5, the producers' default
            // in-flight limit) while they match requests. Only plain reads: the iovec copy
            // holds the first MAX_PAYLOAD_SIZE bytes.
            int matched = 0;
            __u64 off = 0;
            #pragma unroll
            for (int i = 0; i < 5; i++) {
                __s32 length = 0;
                if (i == 0) {
                    length = kafka_response_header(payload, ret, &correlation_id);
                } else {
                    if (iovlen || off + sizeof(struct kafka_response_header) > read_size) {
                        break;
                    }
                    length = kafka_response_header(read_buf + off, read_size - off, &correlation_id);
                }
                if (!length) {
                    break;
                }
                k.stream_id = KAFKA_STREAM_ID(correlation_id);
                req = bpf_map_lookup_elem(&active_l7_requests, &k);
                if (!req || req->protocol != PROTOCOL_KAFKA || req->request_id != correlation_id) {
                    break;
                }
                e->protocol = PROTOCOL_KAFKA;
                e->duration = bpf_ktime_get_ns() - req->ns;
                e->payload_size = req->payload_size;
                COPY_PAYLOAD(e->payload, req->payload_size, req->payload);
                bpf_map_delete_elem(&active_l7_requests, &k);
                send_event(ctx, e, cid, conn);
                matched = 1;
                off += 4 + (__u64)length;
            }
            if (matched) {
                if (pinned == PROTOCOL_UNKNOWN) {
                    conn->protocol[is_tls ? 1 : 0] = PROTOCOL_KAFKA;
                }
                return 0;
            }
            req = 0;
            k.stream_id = -1;
        }
        __u64 dns_off = 0;
        int dns = 0;
        if (L7_ALLOWED(pinned, PROTOCOL_DNS)) {
            if (dns_tcp_length_fits(payload, ret, 1) &&
                is_dns_response(payload + DNS_TCP_LENGTH_SIZE, ret - DNS_TCP_LENGTH_SIZE, &k.stream_id, &e->status)) {
                dns = 1;
                dns_off = DNS_TCP_LENGTH_SIZE;
            } else if (is_dns_response(payload, ret, &k.stream_id, &e->status)) {
                dns = 1;
            }
        }
        if (dns) {
            req = bpf_map_lookup_elem(&active_l7_requests, &k);
            if (!req || req->protocol != PROTOCOL_DNS || req->partial != (dns_off ? 1 : 0)) {
                return 0;
            }
            e->protocol = PROTOCOL_DNS;
            e->duration = bpf_ktime_get_ns() - req->ns;
            __u64 dns_size = ret - dns_off;
            e->payload_size = dns_size;
            COPY_PAYLOAD(e->payload, dns_size, payload + dns_off);
            send_event(ctx, e, cid, conn);
            bpf_map_delete_elem(&active_l7_requests, &k);
            return 0;
        }
        k.stream_id = -1;
        if (L7_ALLOWED(pinned, PROTOCOL_CASSANDRA) && is_cassandra_response(payload, ret, &k.stream_id, &e->status)) {
            req = bpf_map_lookup_elem(&active_l7_requests, &k);
            if (!req || req->protocol != PROTOCOL_CASSANDRA) {
                return 0;
            }
            response = 1;
        } else if (L7_ALLOWED(pinned, PROTOCOL_HTTP2) && looks_like_http2_frame(payload, ret, METHOD_HTTP2_SERVER_FRAMES)) {
            e->protocol = PROTOCOL_HTTP2;
            e->method = METHOD_HTTP2_SERVER_FRAMES;
            e->duration = bpf_ktime_get_ns();
            e->payload_size = ret;
            COPY_PAYLOAD(e->payload, ret, payload);
            send_event(ctx, e, cid, conn);
            return 0;
        } else {
            return 0;
        }
    }

    e->protocol = req->protocol;
    e->payload_size = req->payload_size;
    COPY_PAYLOAD(e->payload, req->payload_size, req->payload);
    if (e->protocol == PROTOCOL_HTTP) {
        response = is_http_response(payload, &e->status);
    } else if (e->protocol == PROTOCOL_POSTGRES) {
        __u8 flags = req->partial;
        response = postgres_response(payload, ret, &tail, &flags);
        req->partial = flags;
        if (!response) {
            return 0; // keeping the query in the map until ReadyForQuery
        }
        e->status = (flags & POSTGRES_FLAG_FAILED) ? STATUS_FAILED : STATUS_OK;
        if (req->request_type == POSTGRES_FRAME_PARSE) {
            e->method = METHOD_STATEMENT_PREPARE;
        }
    } else if (e->protocol == PROTOCOL_REDIS) {
        // req->partial: 0 before the reply, then 1 (ok) or 2 (failed) while it spans reads.
        if (!req->partial) {
            if (!redis_reply_type(payload, &e->status)) {
                bpf_map_delete_elem(&active_l7_requests, &k);
                return 0;
            }
            req->partial = e->status == STATUS_FAILED ? 2 : 1;
        }
        if (tail.end < 2 || TAIL_AT(&tail, 2) != '\r' || TAIL_AT(&tail, 1) != '\n') {
            return 0; // keeping the query in the map
        }
        e->status = req->partial == 2 ? STATUS_FAILED : STATUS_OK;
        response = 1;
    } else if (e->protocol == PROTOCOL_MEMCACHED) {
        // req->partial: 0 before the reply, then 1 (ok), 2 (failed) or 3 (VALUE, ends with END).
        if (!req->partial) {
            int r = memcached_reply_type(payload, ret, &e->status);
            if (!r) {
                bpf_map_delete_elem(&active_l7_requests, &k);
                return 0;
            }
            req->partial = r == 2 ? 3 : (e->status == STATUS_FAILED ? 2 : 1);
        }
        if (tail.end < 2 || TAIL_AT(&tail, 2) != '\r' || TAIL_AT(&tail, 1) != '\n') {
            return 0; // keeping the query in the map
        }
        if (req->partial == 3 && (tail.end < 5 || TAIL_AT(&tail, 5) != 'E' || TAIL_AT(&tail, 4) != 'N' || TAIL_AT(&tail, 3) != 'D')) {
            return 0;
        }
        e->status = req->partial == 2 ? STATUS_FAILED : STATUS_OK;
        response = 1;
    } else if (e->protocol == PROTOCOL_MYSQL) {
        if (req->partial) { // in a result set
            if (!mysql_result_set_end(&tail)) {
                return 0;
            }
            e->status = STATUS_OK;
            response = 1;
        } else {
            response = is_mysql_response(payload, ret, req->request_type, &e->statement_id, &e->status);
            if (response == 2 && !mysql_result_set_end(&tail)) {
                req->partial = 1;
                return 0; // keeping the query in the map until the end of the result set
            }
        }
        if (req->request_type == MYSQL_COM_STMT_PREPARE) {
            e->method = METHOD_STATEMENT_PREPARE;
        }
    } else if (e->protocol == PROTOCOL_MONGO) {
        response = is_mongo_response(payload, ret, req->partial, &e->status);
        if (response == 2) { // partial
            req->partial = 1;
            return 0; // keeping the query in the map
        }
    } else if (e->protocol == PROTOCOL_CLICKHOUSE) {
        // The reply ends with its last packet, so only a read that drained the socket can hold
        // the end.
        __u8 last = tail.end ? TAIL_AT(&tail, 1) : 0xff;
        response = is_clickhouse_response(payload, ret, last, &e->status);
        if (!response) {
            return 0; // keeping the query in the map
        }
    } else if (e->protocol == PROTOCOL_ZOOKEEPER) {
        response = is_zk_response(payload, total_size, &e->status, req->partial);
        if (response == 2) { // partial
            req->partial = 1;
            return 0; // keeping the query in the map
        }
    } else if (e->protocol == PROTOCOL_DUBBO2) {
        response = is_dubbo2_response(payload, &e->status);
    } else if (e->protocol == PROTOCOL_FOUNDATIONDB) {
        response = is_foundationdb_response(payload, ret, &e->status);
        if (response == 2) { // partial
            return 0; // keeping the query in the map
        }
    }
    bpf_map_delete_elem(&active_l7_requests, &k);
    if (!response) {
        return 0;
    }
    // A request that got a response of its own protocol confirms the connection's protocol.
    if (pinned == PROTOCOL_UNKNOWN) {
        conn->protocol[is_tls ? 1 : 0] = e->protocol;
    }
    e->duration = bpf_ktime_get_ns() - req->ns;
    send_event(ctx, e, cid, conn);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_write")
int sys_enter_write(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    return trace_enter_write(ctx, ctx->fd, 0, ctx->buf, ctx->size, 0);
}

SEC("tracepoint/syscalls/sys_enter_writev")
int sys_enter_writev(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    return trace_enter_write(ctx, ctx->fd, 0, ctx->buf, 0, ctx->size);
}

SEC("tracepoint/syscalls/sys_enter_sendmsg")
int sys_enter_sendmsg(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    struct user_msghdr msghdr = {};
    if (bpf_probe_read(&msghdr, sizeof(msghdr), (void *)ctx->buf)) {
        return 0;
    }
    return trace_enter_write(ctx, ctx->fd, 0, (char*)msghdr.msg_iov, 0, msghdr.msg_iovlen);
}

struct mmsghdr {
	struct user_msghdr msg_hdr;
	__u32 msg_len;
};

SEC("tracepoint/syscalls/sys_enter_sendmmsg")
int sys_enter_sendmmsg(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 offset = 0;
    #pragma unroll
    for (int i = 0; i <= 1; i++) {
        if (i >= ctx->size) {
            break;
        }
        struct mmsghdr h = {};
        if (bpf_probe_read(&h , sizeof(h), (void *)(ctx->buf + offset))) {
            return 0;
        }
        offset += sizeof(h);
        trace_enter_write(ctx, ctx->fd, 0, (char*)h.msg_hdr.msg_iov, 0, h.msg_hdr.msg_iovlen);
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_sendto")
int sys_enter_sendto(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    return trace_enter_write(ctx, ctx->fd, 0, ctx->buf, ctx->size, 0);
}

SEC("tracepoint/syscalls/sys_enter_read")
int sys_enter_read(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = id >> 32;
    return trace_enter_read_sized(id, pid, ctx->fd, ctx->buf, 0, 0, ctx->size);
}

SEC("tracepoint/syscalls/sys_enter_readv")
int sys_enter_readv(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = id >> 32;
    return trace_enter_read(id, pid, ctx->fd, ctx->buf, 0, ctx->size);
}

SEC("tracepoint/syscalls/sys_enter_recvmsg")
int sys_enter_recvmsg(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    struct user_msghdr msghdr = {};
    if (bpf_probe_read(&msghdr, sizeof(msghdr), (void *)ctx->buf)) {
        return 0;
    }
    __u32 pid = id >> 32;
    return trace_enter_read(id, pid, ctx->fd, (char*)msghdr.msg_iov, 0, msghdr.msg_iovlen);
}

SEC("tracepoint/syscalls/sys_enter_recvfrom")
int sys_enter_recvfrom(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = id >> 32;
    return trace_enter_read_sized(id, pid, ctx->fd, ctx->buf, 0, 0, ctx->size);
}

SEC("tracepoint/syscalls/sys_exit_read")
int sys_exit_read(struct trace_event_raw_sys_exit__stub* ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    return trace_exit_read(ctx, pid_tgid, pid, 0, ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_readv")
int sys_exit_readv(struct trace_event_raw_sys_exit__stub* ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    return trace_exit_read(ctx, pid_tgid, pid, 0, ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_recvmsg")
int sys_exit_recvmsg(struct trace_event_raw_sys_exit__stub* ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    return trace_exit_read(ctx, pid_tgid, pid, 0, ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_recvfrom")
int sys_exit_recvfrom(struct trace_event_raw_sys_exit__stub* ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    return trace_exit_read(ctx, pid_tgid, pid, 0, ctx->ret);
}
