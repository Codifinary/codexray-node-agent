// Postgres wire protocol
// https://www.pgcon.org/2014/schedule/attachments/330_postgres-for-the-wire.pdf
// https://www.postgresql.org/docs/current/protocol-message-formats.html

#define POSTGRES_FRAME_SIMPLE_QUERY 'Q'
#define POSTGRES_FRAME_PARSE 'P'
#define POSTGRES_FRAME_CLOSE 'C'

static __always_inline
int is_postgres_query(char *buf, __u64 buf_size, __u8 *request_type) {
    char f_cmd;
    int f_length;
    if (buf_size < sizeof(f_cmd)+sizeof(f_length)) {
        return 0;
    }
    bpf_read(buf, f_cmd);
    bpf_read(buf+1, f_length);
    f_length = bpf_htonl(f_length);

    *request_type = f_cmd;
    if ((f_cmd == POSTGRES_FRAME_SIMPLE_QUERY || f_cmd == POSTGRES_FRAME_CLOSE) && f_length+1 == buf_size) {
        return 1;
    }
    char sync[5];
    TRUNCATE_PAYLOAD_SIZE(buf_size);
    bpf_read(buf+buf_size-5, sync);
    if (sync[0] == 'S' && sync[1] == 0 && sync[2] == 0 && sync[3] == 0 && sync[4] == 4) {
        return 1;
    }
    return 0;
}

// The response to a query ends with ReadyForQuery ('Z', length 5, transaction status 'I', 'T'
// or 'E'), the server's last message for every Sync and simple Query. Checking only the first
// message of the first read reported the end of a statement at its first message, and dropped
// those whose reply starts with ParseComplete or BindComplete followed by NoData (an INSERT,
// UPDATE or DELETE sent by pgx: Bind, Describe, Execute, Sync).
//
// Returns 1 at the end of the reply (the read that drained the socket ends with ReadyForQuery),
// 0 while more is to come. *failed is set when a read starts with an ErrorResponse, after any
// ParseComplete, BindComplete, CloseComplete and NoData; an error after rows in the same read
// is not seen.
#define POSTGRES_FLAG_FAILED 1

static __always_inline
int postgres_response(char *buf, __u64 buf_size, struct read_tail *t, __u8 *flags) {
    __u64 off = 0;
    char cmd = 0;
    __s32 length = 0;
    // Skips ParseComplete, BindComplete, CloseComplete and NoData (each 5 bytes). Written out
    // rather than as a loop: kernels before 5.3 reject loops the compiler did not unroll.
#define POSTGRES_SKIP_EMPTY_MESSAGE()                                              \
    if (off + 6 <= buf_size) {                                                     \
        bpf_read(buf+off, cmd);                                                    \
        bpf_read(buf+off+1, length);                                               \
        if ((cmd == '1' || cmd == '2' || cmd == '3' || cmd == 'n') && bpf_htonl(length) == 4) { \
            off += 5;                                                              \
        }                                                                          \
    }
    POSTGRES_SKIP_EMPTY_MESSAGE();
    POSTGRES_SKIP_EMPTY_MESSAGE();
    POSTGRES_SKIP_EMPTY_MESSAGE();
    POSTGRES_SKIP_EMPTY_MESSAGE();
#undef POSTGRES_SKIP_EMPTY_MESSAGE
    if (off + 6 <= buf_size) {
        bpf_read(buf+off, cmd);
        bpf_read(buf+off+1, length);
        length = bpf_htonl(length);
        char field = 0;
        bpf_read(buf+off+5, field);
        // ErrorResponse: its first field is the severity ('S').
        if (cmd == 'E' && length > 4 && length < 65536 && field == 'S') {
            *flags |= POSTGRES_FLAG_FAILED;
        }
    }
    if (t->end < 6) {
        return 0;
    }
    char status = TAIL_AT(t, 1);
    if (TAIL_AT(t, 6) != 'Z' || TAIL_AT(t, 5) != 0 || TAIL_AT(t, 4) != 0 || TAIL_AT(t, 3) != 0 || TAIL_AT(t, 2) != 5) {
        return 0;
    }
    if (status != 'I' && status != 'T' && status != 'E') {
        return 0;
    }
    if (status == 'E') { // in a failed transaction block
        *flags |= POSTGRES_FLAG_FAILED;
    }
    return 1;
}
