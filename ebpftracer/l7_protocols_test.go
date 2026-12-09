// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package ebpftracer

import (
	"bytes"
	"encoding/binary"
	"math"
	"net"
	"os"
	"testing"
	"time"

	"github.com/codifinary/codexray-node-agent/common"
	"github.com/codifinary/codexray-node-agent/ebpftracer/l7"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// l7Exchange is one request and the reply the fake server sends to it, in parts written
// replyGap apart, so that the client reads the reply in several reads.
type l7Exchange struct {
	request  []byte
	requests [][]byte // written one after another before the reply (pipelining)
	reply    [][]byte
}

type l7Case struct {
	name       string
	exchange   l7Exchange
	n          int
	protocol   l7.Protocol
	status     l7.Status
	events     int           // expected events for n exchanges: n if 0, none if -1
	minLatency time.Duration // each event's duration must be at least this
}

const replyGap = 30 * time.Millisecond

// TestL7Protocols runs request/reply exchanges of each protocol through the eBPF programs and
// checks the events: how many, which protocol and status, and that latency covers the whole
// reply. Needs root and eBPF: L7_EBPF_TEST=1, --pid=host in a container.
func TestL7Protocols(t *testing.T) {
	if os.Getenv("L7_EBPF_TEST") == "" {
		t.Skip("set L7_EBPF_TEST=1 to run (needs root and eBPF)")
	}
	var uname unix.Utsname
	require.NoError(t, unix.Uname(&uname))
	require.NoError(t, common.SetKernelVersion(string(bytes.Split(uname.Release[:], []byte{0})[0])))
	events := make(chan Event, 100000)
	tr := NewTracer(0, 0, false, 128)
	require.NoError(t, tr.Run(events))
	defer tr.Close()

	for _, c := range l7Cases() {
		t.Run(c.name, func(t *testing.T) {
			got := runL7Case(t, c, events)
			want := c.events
			switch want {
			case 0:
				want = c.n
			case -1:
				want = 0
			}
			var n int
			for _, e := range got {
				if e.Protocol == c.protocol {
					n++
					assert.Equal(t, c.status, e.Status, "status")
					assert.GreaterOrEqual(t, e.Duration, c.minLatency, "latency covers the whole reply")
				}
			}
			assert.Equal(t, want, n, "%s events (all events: %v)", c.protocol, protocols(got))
		})
	}
}

func protocols(es []*l7.RequestData) map[string]int {
	m := map[string]int{}
	for _, e := range es {
		m[e.Protocol.String()+"/"+e.Status.String()]++
	}
	return m
}

func runL7Case(t *testing.T, c l7Case, events chan Event) []*l7.RequestData {
	replyLen := 0
	for _, p := range c.exchange.reply {
		replyLen += len(p)
	}
	reqs := c.exchange.requests
	if reqs == nil {
		reqs = [][]byte{c.exchange.request}
	}
	reqLen := 0
	for _, r := range reqs {
		reqLen += len(r)
	}
	addr := serve(t, func(conn net.Conn) {
		buf := make([]byte, 65536)
		for {
			got := 0
			for got < reqLen {
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				got += n
			}
			for i, p := range c.exchange.reply {
				if i > 0 {
					time.Sleep(replyGap)
				}
				if _, err := conn.Write(p); err != nil {
					return
				}
			}
		}
	})
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer conn.Close()
	// Drop events left from earlier cases.
	for len(events) > 0 {
		<-events
	}
	buf := make([]byte, 65536) // read like a buffered client: up to the buffer size
	for i := 0; i < c.n; i++ {
		for _, r := range reqs {
			_, err = conn.Write(r)
			require.NoError(t, err)
		}
		got := 0
		for got < replyLen {
			n, err := conn.Read(buf)
			require.NoError(t, err)
			got += n
		}
	}
	fd, pid := fdOf(t, conn), uint32(os.Getpid())
	var res []*l7.RequestData
	deadline := time.After(time.Second)
	for {
		select {
		case e := <-events:
			if e.Type == EventTypeL7Request && e.Pid == pid && e.Fd == fd {
				res = append(res, e.L7Request)
			}
		case <-deadline:
			return res
		}
	}
}

func be32(v uint32) []byte       { return binary.BigEndian.AppendUint32(nil, v) }
func le32(v uint32) []byte       { return binary.LittleEndian.AppendUint32(nil, v) }
func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func l7Cases() []l7Case {
	var cases []l7Case

	// Postgres (pgx: Bind, Describe portal, Execute, Sync in one write).
	bind := cat(pgMsg('B', make([]byte, 8)), pgMsg('D', []byte{'P', 0}), pgMsg('E', make([]byte, 5)), pgMsg('S', nil))
	parse := cat(pgMsg('P', []byte("\x00insert into t values($1)\x00\x00\x00")), bind)
	z := pgMsg('Z', []byte("I"))
	rows := bytes.Repeat(pgMsg('D', cat([]byte{0, 1}, be32(100), bytes.Repeat([]byte{'x'}, 100))), 200)
	pgErr := pgMsg('E', []byte("SERROR\x00C23505\x00Mduplicate key\x00\x00"))
	cases = append(cases,
		l7Case{name: "postgres insert", exchange: l7Exchange{request: bind, reply: [][]byte{cat(pgMsg('2', nil), pgMsg('n', nil), pgMsg('C', []byte("INSERT 0 1\x00")), z)}},
			n: 10, protocol: l7.ProtocolPostgres, status: l7.StatusOk},
		l7Case{name: "postgres insert with parse", exchange: l7Exchange{request: parse, reply: [][]byte{cat(pgMsg('1', nil), pgMsg('2', nil), pgMsg('n', nil), pgMsg('C', []byte("INSERT 0 1\x00")), z)}},
			n: 10, protocol: l7.ProtocolPostgres, status: l7.StatusOk},
		l7Case{name: "postgres select over 3 reads", exchange: l7Exchange{request: bind, reply: [][]byte{cat(pgMsg('2', nil), pgMsg('T', []byte{0, 0}), rows), rows, cat(pgMsg('C', []byte("SELECT 400\x00")), z)}},
			n: 5, protocol: l7.ProtocolPostgres, status: l7.StatusOk, minLatency: 2 * replyGap},
		l7Case{name: "postgres error", exchange: l7Exchange{request: bind, reply: [][]byte{cat(pgErr, z)}},
			n: 5, protocol: l7.ProtocolPostgres, status: l7.StatusFailed},
		l7Case{name: "postgres error after parse", exchange: l7Exchange{request: parse, reply: [][]byte{cat(pgMsg('1', nil), pgErr, z)}},
			n: 5, protocol: l7.ProtocolPostgres, status: l7.StatusFailed},
	)

	// Redis.
	get := []byte("*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n")
	big := bytes.Repeat([]byte{'v'}, 20000)
	cases = append(cases,
		l7Case{name: "redis bulk over 2 reads", exchange: l7Exchange{request: get, reply: [][]byte{cat([]byte("$20000\r\n"), big[:5000]), cat(big[5000:], []byte("\r\n"))}},
			n: 5, protocol: l7.ProtocolRedis, status: l7.StatusOk, minLatency: replyGap},
		l7Case{name: "redis resp3 map", exchange: l7Exchange{request: get, reply: [][]byte{[]byte("%1\r\n+a\r\n:1\r\n")}},
			n: 5, protocol: l7.ProtocolRedis, status: l7.StatusOk},
		l7Case{name: "redis error", exchange: l7Exchange{request: get, reply: [][]byte{[]byte("-ERR wrong type\r\n")}},
			n: 5, protocol: l7.ProtocolRedis, status: l7.StatusFailed},
		l7Case{name: "redis resp3 blob error", exchange: l7Exchange{request: get, reply: [][]byte{[]byte("!9\r\nERR boom\r\n")}},
			n: 5, protocol: l7.ProtocolRedis, status: l7.StatusFailed},
	)

	// Memcached.
	mget := []byte("get somekey\r\n")
	val := bytes.Repeat([]byte{'m'}, 3000)
	cases = append(cases,
		l7Case{name: "memcached miss", exchange: l7Exchange{request: mget, reply: [][]byte{[]byte("END\r\n")}},
			n: 5, protocol: l7.ProtocolMemcached, status: l7.StatusOk},
		l7Case{name: "memcached hit over 2 reads", exchange: l7Exchange{request: mget, reply: [][]byte{cat([]byte("VALUE somekey 0 3000\r\n"), val[:1000]), cat(val[1000:], []byte("\r\nEND\r\n"))}},
			n: 5, protocol: l7.ProtocolMemcached, status: l7.StatusOk, minLatency: replyGap},
	)

	// MySQL: COM_QUERY, a result set in 2 reads (column count, column, EOF, rows, EOF).
	myPkt := func(seq byte, payload []byte) []byte {
		return cat([]byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), seq}, payload)
	}
	q := []byte("select x from t")
	myQuery := myPkt(0, cat([]byte{3}, q))
	eof := []byte{0xfe, 0, 0, 2, 0}
	var myRows []byte
	for i := 0; i < 50; i++ {
		myRows = append(myRows, myPkt(byte(4+i), cat([]byte{20}, bytes.Repeat([]byte{'r'}, 20)))...)
	}
	cases = append(cases,
		l7Case{name: "mysql result set over 2 reads", exchange: l7Exchange{request: myQuery, reply: [][]byte{
			cat(myPkt(1, []byte{1}), myPkt(2, cat([]byte{3}, []byte("def"), bytes.Repeat([]byte{0}, 10))), myPkt(3, eof), myRows),
			myPkt(54, eof)}},
			n: 5, protocol: l7.ProtocolMysql, status: l7.StatusOk, minLatency: replyGap},
		l7Case{name: "mysql ok", exchange: l7Exchange{request: myQuery, reply: [][]byte{myPkt(1, []byte{0, 1, 0, 2, 0, 0, 0})}},
			n: 5, protocol: l7.ProtocolMysql, status: l7.StatusOk},
	)

	// MongoDB OP_MSG.
	mongoMsg := func(responseTo uint32, doc []byte) []byte {
		body := cat(le32(0), []byte{0}, doc)
		return cat(le32(uint32(16+len(body))), le32(7), le32(responseTo), le32(2013), body)
	}
	bsonDoc := func(elems ...[]byte) []byte {
		e := cat(elems...)
		return cat(le32(uint32(4+len(e)+1)), e, []byte{0})
	}
	dbl := func(name string, v float64) []byte {
		return cat([]byte{0x01}, []byte(name), []byte{0}, binary.LittleEndian.AppendUint64(nil, math.Float64bits(v)))
	}
	find := mongoMsg(0, bsonDoc(dbl("find", 1)))
	cases = append(cases,
		l7Case{name: "mongo ok", exchange: l7Exchange{request: find, reply: [][]byte{mongoMsg(7, bsonDoc(dbl("n", 1), dbl("ok", 1)))}},
			n: 5, protocol: l7.ProtocolMongo, status: l7.StatusOk},
		l7Case{name: "mongo command failed", exchange: l7Exchange{request: find, reply: [][]byte{mongoMsg(7, bsonDoc(dbl("ok", 0), dbl("code", 11000)))}},
			n: 5, protocol: l7.ProtocolMongo, status: l7.StatusFailed},
	)

	// Cassandra: v4 envelope, v5 frame (6-byte header, envelope, 4-byte CRC32).
	env := func(version byte, stream uint16, opcode byte, body []byte) []byte {
		return cat([]byte{version, 0, byte(stream >> 8), byte(stream), opcode}, be32(uint32(len(body))), body)
	}
	frame := func(e []byte) []byte {
		h := []byte{byte(len(e)), byte(len(e) >> 8), byte(len(e)>>16)&1 | 2, 0, 0, 0} // self-contained
		return cat(h, e, make([]byte, 4))
	}
	cq := cat(be32(8), []byte("select 1"), []byte{0, 1, 0})
	cases = append(cases,
		l7Case{name: "cassandra v4", exchange: l7Exchange{request: env(4, 1, 7, cq), reply: [][]byte{env(0x84, 1, 8, be32(1))}},
			n: 5, protocol: l7.ProtocolCassandra, status: l7.StatusOk},
		l7Case{name: "cassandra v3", exchange: l7Exchange{request: env(3, 1, 7, cq), reply: [][]byte{env(0x83, 1, 8, be32(1))}},
			n: 5, protocol: l7.ProtocolCassandra, status: l7.StatusOk},
		l7Case{name: "cassandra v5 framed", exchange: l7Exchange{request: frame(env(5, 1, 7, cq)), reply: [][]byte{frame(env(0x85, 1, 8, be32(1)))}},
			n: 5, protocol: l7.ProtocolCassandra, status: l7.StatusOk},
		l7Case{name: "cassandra v5 framed error", exchange: l7Exchange{request: frame(env(5, 1, 7, cq)), reply: [][]byte{frame(env(0x85, 1, 0, be32(0x2200)))}},
			n: 5, protocol: l7.ProtocolCassandra, status: l7.StatusFailed},
	)

	// Kafka: 5 Produce requests in flight, answered in one write.
	kreq := func(corr uint32) []byte {
		b := cat([]byte{0, 0, 0, 9}, be32(corr), []byte{0, 3}, []byte("kgo"), make([]byte, 16))
		return frameLen(b)
	}
	kresp := func(corr uint32) []byte { return frameLen(cat(be32(corr), make([]byte, 12))) }
	cases = append(cases,
		l7Case{name: "kafka 5 in flight", exchange: l7Exchange{
			requests: [][]byte{kreq(0), kreq(1), kreq(2), kreq(3), kreq(4)},
			reply:    [][]byte{cat(kresp(0), kresp(1), kresp(2), kresp(3), kresp(4))}},
			n: 1, events: 5, protocol: l7.ProtocolKafka, status: l7.StatusUnknown},
	)

	// HTTP/1: the method must be followed by a space.
	cases = append(cases,
		l7Case{name: "http get", exchange: l7Exchange{request: []byte("GET /health HTTP/1.1\r\nHost: x\r\n\r\n"), reply: [][]byte{[]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")}},
			n: 5, protocol: l7.ProtocolHTTP, status: 200},
		l7Case{name: "binary write starting with GET", exchange: l7Exchange{request: cat([]byte("GETX"), bytes.Repeat([]byte{'a'}, 30)), reply: [][]byte{[]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")}},
			n: 5, events: -1, protocol: l7.ProtocolHTTP, status: 200},
	)

	// DNS over TCP (2-byte length prefix).
	dnsQ := cat([]byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}, []byte("\x07example\x03com\x00"), []byte{0, 1, 0, 1})
	dnsA := cat([]byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, []byte("\x07example\x03com\x00"), []byte{0, 1, 0, 1},
		[]byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34})
	tcpLen := func(b []byte) []byte { return cat([]byte{byte(len(b) >> 8), byte(len(b))}, b) }
	cases = append(cases,
		l7Case{name: "dns over tcp", exchange: l7Exchange{request: tcpLen(dnsQ), reply: [][]byte{tcpLen(dnsA)}},
			n: 5, protocol: l7.ProtocolDNS, status: 0},
	)
	return cases
}

func frameLen(b []byte) []byte { return cat(be32(uint32(len(b))), b) }

func pgMsg(t byte, body []byte) []byte {
	return cat([]byte{t}, be32(uint32(len(body)+4)), body)
}
