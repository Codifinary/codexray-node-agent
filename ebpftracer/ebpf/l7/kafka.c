// https://kafka.apache.org/protocol.html

struct kafka_request_header {
    __s32 length;
    __s16 api_key;
    __s16 api_version;
    __s32 correlation_id;
};

struct kafka_response_header {
    __s32 length;
    __s32 correlation_id;
};

static __always_inline
int is_kafka_request(char *buf, __u64 buf_size, __s32 *request_id) {
    struct kafka_request_header h = {};
    if (buf_size < sizeof(h)) {
        return 0;
    }
    bpf_read(buf, h);

    h.length = bpf_htonl(h.length);
    if (h.length+4 != buf_size) {
        return 0;
    }
    h.api_key = bpf_htons(h.api_key);
//    h.api_version = bpf_htons(h.api_version);
    h.correlation_id = bpf_htonl(h.correlation_id);
    // Clients number requests from 0 on each connection, so 0 is a valid correlation id.
    if (h.correlation_id < 0 || h.api_key < 0 || h.api_key > 67) {
        return 0;
    }
    // Every request header version carries client_id right after the correlation id, as a
    // nullable STRING (INT16 length, -1 for null). Checking it tells Kafka from ZooKeeper,
    // whose header (length, xid, op code) the fields above also fit: a ZooKeeper request has
    // the high half of an INT32 length here, which is 0. An empty client_id is therefore not
    // accepted; the common clients (Java, librdkafka, sarama, franz-go) all send one.
    if (buf_size < sizeof(h) + 3) {
        return 0;
    }
    __s16 client_id_len = 0;
    bpf_read(buf + sizeof(h), client_id_len);
    client_id_len = bpf_htons(client_id_len);
    if (client_id_len != -1) {
        if (client_id_len < 1 || client_id_len > 255 || sizeof(h) + 2 + client_id_len > buf_size) {
            return 0;
        }
        char c = 0;
        bpf_read(buf + sizeof(h) + 2, c);
        if (c < 0x20 || c > 0x7e) {
            return 0;
        }
    }
    *request_id = h.correlation_id;
    return 1;
}

// Producers keep up to 5 requests in flight on a connection (max.in.flight.requests), so each
// request is kept under its own key: the low 15 bits of its correlation id as stream_id. A
// response is matched by its correlation id, checked in full against the request's.
#define KAFKA_STREAM_ID(correlation_id) ((__s16)((correlation_id) & 0x7fff))

// Reads the response header at buf. Returns its length (> 0) and sets *correlation_id.
static __always_inline
__s32 kafka_response_header(char *buf, __u64 buf_size, __s32 *correlation_id) {
    struct kafka_response_header h = {};
    if (buf_size < sizeof(h)) {
        return 0;
    }
    if (bpf_probe_read(&h, sizeof(h), buf)) {
        return 0;
    }
    h.length = bpf_htonl(h.length);
    h.correlation_id = bpf_htonl(h.correlation_id);
    if (h.length < 4 || h.correlation_id < 0) {
        return 0;
    }
    *correlation_id = h.correlation_id;
    return h.length;
}
