#define DNS_QR_RESPONSE 0b10000000
#define DNS_OPCODE 0b01111000
#define DNS_Z 0b11110000
#define DNS_RCODE 0b00001111

struct dns_header {
    __s16 id;
    __u8 bits0;
    __u8 bits1;
    __s16 qdcount;
};

static __always_inline
int is_dns_request(char *buf, __u64 buf_size, __s16 *stream_id) {
    struct dns_header h = {};
    if (buf_size < sizeof(h)) {
        return 0;
    }
    bpf_read(buf, h);
    if (h.bits0 & DNS_QR_RESPONSE) {
        return 0;
    }
    if (h.bits0 & DNS_OPCODE) {
       return 0;
    }
    h.qdcount = bpf_ntohs(h.qdcount);

    if (h.qdcount != 1) {
        return 0;
    }
    *stream_id = h.id;
    return 1;
}

static __always_inline
int is_dns_response(char *buf, __u64 buf_size, __s16 *stream_id, __s32 *status) {
    struct dns_header h = {};
    if (buf_size < sizeof(h)) {
        return 0;
    }
    bpf_read(buf, h);
    if (!(h.bits0 & DNS_QR_RESPONSE)) {
        return 0;
    }
    if (h.bits0 & DNS_OPCODE) {
       return 0;
    }
    h.qdcount = bpf_ntohs(h.qdcount);
    if (h.qdcount != 1) {
        return 0;
    }
    *status = h.bits1 & DNS_RCODE;
    *stream_id = h.id;
    return 1;
}

// DNS over TCP: every message is preceded by its length (2 bytes). A request is one message; a
// response may span reads.
#define DNS_TCP_LENGTH_SIZE 2

static __always_inline
int dns_tcp_length_fits(char *buf, __u64 buf_size, int response) {
    __u16 len = 0;
    if (buf_size < DNS_TCP_LENGTH_SIZE + sizeof(struct dns_header)) {
        return 0;
    }
    bpf_read(buf, len);
    len = bpf_ntohs(len);
    if (response) {
        return len >= sizeof(struct dns_header) && len + DNS_TCP_LENGTH_SIZE >= buf_size;
    }
    return len + DNS_TCP_LENGTH_SIZE == buf_size;
}
