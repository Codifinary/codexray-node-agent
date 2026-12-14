// Redis serialization protocol (RESP) specification
// https://redis.io/docs/reference/protocol-spec/

static __always_inline
int is_redis_query(char *buf, __u64 buf_size) {
    if (buf_size < 5) {
        return 0;
    }
    char b[5];
    bpf_read(buf, b);
    if (b[0] != '*' || b[1] < '0' || b[1] > '9') {
        return 0;
    }
    // *3\r\n...
    if (b[2] == '\r' && b[3] == '\n') {
        return 1;
    }
    // *12\r\n...
    if (b[2] >= '0' && b[2] <= '9' && b[3] == '\r' && b[4] == '\n') {
        return 1;
    }
    return 0;
}

// Returns 1 if buf starts with a RESP2 or RESP3 reply type, setting *status. A reply can span
// reads: it ends with CRLF at the end of a read that drained the socket (see trace_exit_read).
static __always_inline
int redis_reply_type(char *buf, __s32 *status) {
    char type;
    bpf_read(buf, type);
    switch (type) {
    case '+': case ':': case '$': case '*':                         // RESP2
    case '%': case '~': case '_': case '#': case ',': case '(':     // RESP3: map, set, null, bool, double, big number
    case '=': case '|':                                             // RESP3: verbatim string, attribute
        *status = STATUS_OK;
        return 1;
    case '-': case '!':                                             // error, RESP3 blob error
        *status = STATUS_FAILED;
        return 1;
    }
    return 0;
}
