// Copyright Codexray
// SPDX-License-Identifier: Apache-2.0

package ebpftracer

import (
	"bytes"
	"encoding/binary"
	"io"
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

// TestL7ProtocolDetection loads the eBPF programs and checks which protocol each request on a
// Kafka-framed and a ZooKeeper-framed TCP connection is reported as. Needs root and a kernel
// with eBPF: run with L7_EBPF_TEST=1 (for example in a privileged container).
//
// Kafka requests with a small correlation id also fit the ZooKeeper request check, and some
// Kafka writes fit the HTTP/2 frame check; both used to run before Kafka on every write.
func TestL7ProtocolDetection(t *testing.T) {
	if os.Getenv("L7_EBPF_TEST") == "" {
		t.Skip("set L7_EBPF_TEST=1 to run (needs root and eBPF)")
	}
	var uname unix.Utsname
	require.NoError(t, unix.Uname(&uname))
	require.NoError(t, common.SetKernelVersion(string(bytes.Split(uname.Release[:], []byte{0})[0])))

	events := make(chan Event, 10000)
	tr := NewTracer(0, 0, false, 128)
	require.NoError(t, tr.Run(events))
	defer tr.Close()

	kafkaAddr := serve(t, func(c net.Conn) { // echoes the correlation id
		for {
			req, err := readFrame(c)
			if err != nil {
				return
			}
			if len(req) < 8 {
				continue
			}
			resp := make([]byte, 12)
			binary.BigEndian.PutUint32(resp[0:], 8)
			copy(resp[4:8], req[4:8])
			if _, err = c.Write(resp); err != nil {
				return
			}
		}
	})
	zkAddr := serve(t, func(c net.Conn) { // echoes the xid with zxid 0 and error 0
		for {
			req, err := readFrame(c)
			if err != nil {
				return
			}
			resp := make([]byte, 4+16)
			binary.BigEndian.PutUint32(resp[0:], 16)
			copy(resp[4:8], req[0:4])
			if _, err = c.Write(resp); err != nil {
				return
			}
		}
	})

	kafka, err := net.Dial("tcp", kafkaAddr)
	require.NoError(t, err)
	defer kafka.Close()
	zk, err := net.Dial("tcp", zkAddr)
	require.NoError(t, err)
	defer zk.Close()

	// Correlation ids start at 0 on a new connection, as Kafka clients number them; ids up to 19
	// are also valid ZooKeeper op codes.
	for corr := int32(0); corr < 30; corr++ {
		req := []byte{0, 1, 0, 11} // Fetch v11
		req = binary.BigEndian.AppendUint32(req, uint32(corr))
		req = binary.BigEndian.AppendUint16(req, 3)
		req = append(req, "kgo"...)
		req = append(req, make([]byte, 16)...)
		roundTrip(t, kafka, frame(req), 12)
	}
	// A write on the Kafka connection that looks like an HTTP/2 HEADERS frame on stream 1.
	_, err = kafka.Write([]byte{0, 0, 4, 1, 4, 0, 0, 0, 1, 0x82, 0x84, 0x86, 0x41})
	require.NoError(t, err)

	for xid := int32(1); xid <= 10; xid++ {
		req := binary.BigEndian.AppendUint32(nil, uint32(xid))
		req = binary.BigEndian.AppendUint32(req, 4) // getData
		req = binary.BigEndian.AppendUint32(req, 2)
		req = append(req, "/a"...)
		req = append(req, 0) // watch
		roundTrip(t, zk, frame(req), 20)
	}

	kafkaFd, zkFd := fdOf(t, kafka), fdOf(t, zk)
	got := map[uint64]map[l7.Protocol]int{kafkaFd: {}, zkFd: {}}
	pid := uint32(os.Getpid())
	deadline := time.After(3 * time.Second)
loop:
	for {
		select {
		case e := <-events:
			if e.Type == EventTypeL7Request && e.Pid == pid && got[e.Fd] != nil {
				got[e.Fd][e.L7Request.Protocol]++
			}
		case <-deadline:
			break loop
		}
	}
	t.Logf("kafka connection: %v", got[kafkaFd])
	t.Logf("zookeeper connection: %v", got[zkFd])

	assert.Equal(t, 30, got[kafkaFd][l7.ProtocolKafka], "every Kafka request reported as Kafka")
	assert.Zero(t, got[kafkaFd][l7.ProtocolZookeeper], "no Kafka request reported as ZooKeeper")
	assert.Zero(t, got[kafkaFd][l7.ProtocolHTTP2], "no HTTP/2 on a confirmed Kafka connection")
	assert.Equal(t, 10, got[zkFd][l7.ProtocolZookeeper], "every ZooKeeper request reported as ZooKeeper")
	assert.Zero(t, got[zkFd][l7.ProtocolKafka], "no ZooKeeper request reported as Kafka")
}

func serve(t *testing.T, handle func(net.Conn)) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return l.Addr().String()
}

func frame(body []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func readFrame(c net.Conn) ([]byte, error) {
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h)
	if n > 1<<20 {
		// Not a frame (the HTTP/2-looking write): drop the connection's remaining input.
		return nil, io.EOF
	}
	b := make([]byte, n)
	_, err := io.ReadFull(c, b)
	return b, err
}

func roundTrip(t *testing.T, c net.Conn, req []byte, respLen int) {
	_, err := c.Write(req)
	require.NoError(t, err)
	_, err = io.ReadFull(c, make([]byte, respLen))
	require.NoError(t, err)
}

func fdOf(t *testing.T, c net.Conn) uint64 {
	rc, err := c.(*net.TCPConn).SyscallConn()
	require.NoError(t, err)
	var fd uint64
	require.NoError(t, rc.Control(func(f uintptr) { fd = uint64(f) }))
	return fd
}
