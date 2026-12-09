#define CLICKHOUSE_QUERY_ID_SIZE 36

#define CLICKHOUSE_QUERY_KIND_INITIAL 1
#define CLICKHOUSE_QUERY_KIND_SECONDARY 2

#define CLICKHOUSE_CLIENT_CODE_QUERY 1

#define CLICKHOUSE_SERVER_CODE_EXCEPTION 2
#define CLICKHOUSE_SERVER_CODE_END_OF_STREAM 5

static __always_inline
int is_clickhouse_query(char *buf, __u64 buf_size) {
    __u8 b[CLICKHOUSE_QUERY_ID_SIZE+3];
    bpf_read(buf, b);
    if (b[0] != CLICKHOUSE_CLIENT_CODE_QUERY) {
        return 0;
    }
    int offset = 0;
    if (b[1] == 0) {
        offset = 2;
    } else if (b[1] == CLICKHOUSE_QUERY_ID_SIZE) {
        offset = 2 + CLICKHOUSE_QUERY_ID_SIZE;
    } else {
        return 0;
    }
    if (b[offset] != CLICKHOUSE_QUERY_KIND_INITIAL && b[offset] != CLICKHOUSE_QUERY_KIND_SECONDARY) {
        return 0;
    }
    return 1;
}

// A ClickHouse reply is a sequence of packets: Data (the first one is an empty header block,
// sent before the query runs), Progress, ProfileEvents, TableColumns, Log and so on, ending
// with EndOfStream (a single byte, code 5) or Exception (code 2). Clients read through a
// buffer, so one read can hold several packets or start inside one, and the first byte of
// such a read is arbitrary. The query therefore ends only on:
//   - an Exception at the start of a read, checked down to its name ("DB::..."), or
//   - a read whose last byte is EndOfStream (last_byte, 0xff when unknown; the caller passes
//     it only for reads that drained the socket).
// Data no longer ends a query: it ended INSERTs at the header block, before any data was sent.
static __always_inline
int is_clickhouse_response(char *buf, __u64 size, __u8 last_byte, __s32 *status) {
    __u8 b[10] = {};
    bpf_read(buf, b);
    // Exception: code, Int32 error code, then the exception name as a String ("DB::Exception",
    // "DB::NetException", ...): one length byte and the "DB::" prefix.
    if (size >= sizeof(b) && b[0] == CLICKHOUSE_SERVER_CODE_EXCEPTION &&
        b[5] >= 4 && b[5] < 128 && b[6] == 'D' && b[7] == 'B' && b[8] == ':' && b[9] == ':') {
        *status = STATUS_FAILED;
        return 1;
    }
    if (last_byte == CLICKHOUSE_SERVER_CODE_END_OF_STREAM) {
        *status = STATUS_OK;
        return 1;
    }
    return 0;
}
