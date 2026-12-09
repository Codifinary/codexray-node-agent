// https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/

#define MONGO_OP_COMPRESSED 2012
#define MONGO_OP_MSG        2013

struct mongo_header {
    __s32 length;
    __s32 request_id;
    __s32 response_to;
    __s32 op_code;
};

static __always_inline
int is_mongo_query(char *buf, __u64 buf_size) {
    struct mongo_header h = {};
    if (buf_size < sizeof(h)) {
        return 0;
    }
    bpf_read(buf, h);
    if (h.response_to == 0 && (h.op_code == MONGO_OP_MSG || h.op_code == MONGO_OP_COMPRESSED)) {
        return 1;
    }
    return 0;
}

// Returns 1 for an OP_MSG or OP_COMPRESSED reply, 2 if only the 4-byte length was read so far.
// A command that fails is answered with ok: 0 as the first field of the body document
// ({ok: 0, errmsg, code, codeName}); successful replies carry ok: 1, usually last. Write errors
// (writeErrors with ok: 1) and OP_COMPRESSED bodies are not read.
static __always_inline
int is_mongo_response(char *buf, __u64 buf_size, __u8 partial, __s32 *status) {
    if (partial == 0 && buf_size == 4) { //partial read
        return 2;
    }
    struct mongo_header h = {};
    if (partial) {
        bpf_read(buf+4, h.response_to);
        bpf_read(buf+8, h.op_code);
    } else {
        bpf_read(buf, h);
    }
    if (h.response_to == 0) {
        return 0;
    }
    if (h.op_code == MONGO_OP_COMPRESSED) {
        *status = STATUS_UNKNOWN;
        return 1;
    }
    if (h.op_code != MONGO_OP_MSG) {
        return 0;
    }
    *status = STATUS_OK;
    // flagBits (4), section kind 0 (1), document length (4), then the first element:
    // type (1), name "ok\0" (3), value (8 for a double, 4 for an int32).
    __u64 off = partial ? 12 : 16;
    if (buf_size < off + 4 + 1 + 4 + 1 + 3 + 4) {
        return 1;
    }
    struct {
        __u8 kind;
        __u8 doc_len[4];
        __u8 type;
        char name[3];
        __u8 value[8];
    } __attribute__((packed)) b = {};
    bpf_read(buf+off+4, b);
    if (b.kind != 0 || b.name[0] != 'o' || b.name[1] != 'k' || b.name[2] != 0) {
        return 1;
    }
    if (b.type == 0x01 && buf_size >= off + 4 + sizeof(b)) { // double
        __u64 v = 0;
        __builtin_memcpy(&v, b.value, sizeof(v));
        if (v == 0 || v == 0x8000000000000000ULL) { // 0.0, -0.0
            *status = STATUS_FAILED;
        }
    } else if (b.type == 0x10) { // int32
        __u32 v = 0;
        __builtin_memcpy(&v, b.value, sizeof(v));
        if (v == 0) {
            *status = STATUS_FAILED;
        }
    }
    return 1;
}
