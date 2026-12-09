// https://github.com/apache/cassandra/blob/trunk/doc/native_protocol_v4.spec
// https://github.com/apache/cassandra/blob/trunk/doc/native_protocol_v5.spec

// The first byte of an envelope is the protocol version, with the high bit set in responses.
// Protocol v5 (the default of Cassandra 4.0 and current drivers) wraps envelopes, once the
// connection is set up, in frames with a 6-byte header (uncompressed: 17-bit payload length,
// self-contained flag, CRC24); only the first envelope of a frame is looked at. LZ4-compressed
// v5 frames are not read.
#define CASSANDRA_RESPONSE_BIT   0x80
#define CASSANDRA_V5_FRAME_HEADER 6

#define CASSANDRA_OPCODE_ERROR      0x00
#define CASSANDRA_OPCODE_QUERY      0x07
#define CASSANDRA_OPCODE_RESULT     0x08
#define CASSANDRA_OPCODE_EXECUTE    0x0A
#define CASSANDRA_OPCODE_BATCH      0x0D

struct cassandra_header {
    __u8 version;
    __u8 flags;
    __s16 stream_id;
    __u8 opcode;
};

// Reads the envelope header at the start of buf (framed = 0: v3, v4, and v5 before framing) or
// after a v5 frame header (framed = 1). A response frame may span reads, so its length is only
// checked against the read for requests.
static __always_inline
int cassandra_read_header(char *buf, __u64 buf_size, int response, int framed, struct cassandra_header *h) {
    __u8 want = response ? CASSANDRA_RESPONSE_BIT : 0;
    if (!framed) {
        if (buf_size < sizeof(*h)) {
            return 0;
        }
        bpf_read(buf, *h);
        return h->version == (want | 3) || h->version == (want | 4) || h->version == (want | 5);
    }
    if (buf_size < CASSANDRA_V5_FRAME_HEADER + sizeof(*h)) {
        return 0;
    }
    __u8 fh[3];
    bpf_read(buf, fh);
    __u32 len = (__u32)fh[0] | (__u32)fh[1] << 8 | ((__u32)fh[2] & 1) << 16;
    if (len < sizeof(*h) || (!response && CASSANDRA_V5_FRAME_HEADER + len > buf_size)) {
        return 0;
    }
    bpf_read(buf + CASSANDRA_V5_FRAME_HEADER, *h);
    return h->version == (want | 5);
}

static __always_inline
int cassandra_request_opcode(struct cassandra_header *h, __s16 *stream_id) {
    if (h->opcode == CASSANDRA_OPCODE_QUERY || h->opcode == CASSANDRA_OPCODE_EXECUTE || h->opcode == CASSANDRA_OPCODE_BATCH) {
        *stream_id = h->stream_id;
        return 1;
    }
    return 0;
}

static __always_inline
int is_cassandra_request(char *buf, __u64 buf_size, __s16 *stream_id) {
    struct cassandra_header h = {};
    if (cassandra_read_header(buf, buf_size, 0, 0, &h) && cassandra_request_opcode(&h, stream_id)) {
        return 1;
    }
    if (cassandra_read_header(buf, buf_size, 0, 1, &h) && cassandra_request_opcode(&h, stream_id)) {
        return 1;
    }
    return 0;
}

static __always_inline
int cassandra_response_opcode(struct cassandra_header *h, __s16 *stream_id, __s32 *status) {
    if (h->opcode == CASSANDRA_OPCODE_RESULT) {
        *stream_id = h->stream_id;
        *status = STATUS_OK;
        return 1;
    }
    if (h->opcode == CASSANDRA_OPCODE_ERROR) {
        *stream_id = h->stream_id;
        *status = STATUS_FAILED;
        return 1;
    }
    return 0;
}

static __always_inline
int is_cassandra_response(char *buf, __u64 buf_size, __s16 *stream_id, __s32 *status) {
    struct cassandra_header h = {};
    if (cassandra_read_header(buf, buf_size, 1, 0, &h) && cassandra_response_opcode(&h, stream_id, status)) {
        return 1;
    }
    if (cassandra_read_header(buf, buf_size, 1, 1, &h) && cassandra_response_opcode(&h, stream_id, status)) {
        return 1;
    }
    return 0;
}
