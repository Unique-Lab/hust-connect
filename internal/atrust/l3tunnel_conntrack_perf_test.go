package atrust

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func TestConntrackLRUEvictsLeastRecentlyUsed(t *testing.T) {
	m := newConntrackMgr()
	now := time.Unix(1000, 0)
	m.now = func() time.Time { return now }
	keys := make([]packetMeta, defaultConntrackMaxEntries)
	flows := make([]*conntrack, len(keys))
	for i := range keys {
		keys[i] = packetMeta{srcPort: uint16(i)}
		flows[i] = m.getOrCreate(m.epoch, keys[i], "app")
	}
	// Refresh the oldest flow so the next flow must be evicted instead.
	m.getOrCreate(m.epoch, keys[0], "app")
	m.getOrCreate(m.epoch, packetMeta{srcPort: 65535}, "app")
	if m.byKey[keys[0]] != flows[0] || m.byKey[keys[1]] != nil || !errors.Is(flows[1].authErr, errConntrackEvicted) {
		t.Fatal("capacity eviction did not preserve LRU order")
	}
	// Remove the oldest, newest and an interior entry, then exercise maintenance.
	m.mu.Lock()
	for _, key := range []packetMeta{keys[2], keys[0], keys[100]} {
		m.removeLocked(m.byKey[key], errConntrackEvicted)
	}
	m.mu.Unlock()
	now = now.Add(defaultConntrackTTL)
	m.removeExpired(nil)
	if len(m.byKey) != 0 || len(m.outstanding) != 0 {
		t.Fatal("expired flows remain indexed")
	}
	m.getOrCreate(m.epoch, keys[0], "app")
	m.close()
	if len(m.byKey) != 0 {
		t.Fatal("close left indexed flows")
	}
}

func BenchmarkConntrackChurn(b *testing.B) {
	m := newConntrackMgr()
	now := time.Unix(1000, 0)
	m.now = func() time.Time { return now }
	for i := range defaultConntrackMaxEntries {
		m.getOrCreate(m.epoch, packetMeta{srcPort: uint16(i)}, "app")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		key := packetMeta{srcPort: uint16(i), dstPort: uint16(i>>16) + 1}
		m.getOrCreate(m.epoch, key, "app")
	}
}

func TestPacketAuthResultPreservesQueueAndLifecycle(t *testing.T) {
	for _, state := range []string{"pending", "complete", "evicted", "epoch", "closed"} {
		t.Run(state, func(t *testing.T) {
			m, flows := pendingAuthFlows(t, 1)
			ct := flows[0]
			epoch := m.epoch
			switch state {
			case "complete":
				m.nextAuthBatch(epoch, 1)
				m.completeAuth(epoch, ct.authID, "token", nil)
			case "evicted":
				m.mu.Lock()
				m.removeLocked(ct, errConntrackEvicted)
				m.mu.Unlock()
			case "epoch":
				m.advanceEpoch()
			case "closed":
				m.close()
			}
			packet := []byte{2}
			ct.sendMu.Lock()
			token, err, ready := m.packetAuthResult(epoch, ct, packet)
			ct.sendMu.Unlock()
			switch state {
			case "pending":
				packet[0] = 3
				if err != nil || ready || len(ct.pending) != 2 || ct.pending[1].data[0] != 2 {
					t.Fatal("pending packet was not independently queued")
				}
			case "complete":
				if err != nil || !ready || token != "token" {
					t.Fatal("completed authorization changed")
				}
			default:
				if err == nil || !ready {
					t.Fatal("invalid flow accepted packet")
				}
			}
		})
	}
}

func BenchmarkConntrackPendingWrite(b *testing.B) {
	m := newConntrackMgr()
	now := time.Unix(1000, 0)
	m.now = func() time.Time { return now }
	c := &l3TunnelConn{conntrackMgr: m, authWake: make(chan struct{}, 1)}
	packet := makeUDPPacket(12345, 53)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		key := packetMeta{srcPort: uint16(i), dstPort: uint16(i>>16) + 1, proto: 17}
		if err := c.writePacketObserved(key, "app", packet, packetObservation{}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkConntrackEstablished exercises real parsing and flow state with a
// serialized in-memory frame sink. It excludes TLS, socket I/O and routing.
func BenchmarkConntrackEstablished(b *testing.B) {
	for _, mode := range []string{"send", "receive", "mixed"} {
		for _, flows := range []int{1, 1024} {
			b.Run(fmt.Sprintf("%s/%d", mode, flows), func(b *testing.B) {
				m := newConntrackMgr()
				packets := make([][]byte, flows)
				replies := make([][]byte, flows)
				keys := make([]packetMeta, flows)
				for i := range packets {
					packet := makeUDPPacket(uint16(10000+i), 443)
					packet = append(packet, make([]byte, 1400-len(packet))...)
					binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
					binary.BigEndian.PutUint16(packet[24:], uint16(len(packet)-20))
					key, err := buildPacketMeta(packet)
					if err != nil {
						b.Fatal(err)
					}
					keys[i], packets[i] = key, packet
					reply := append([]byte(nil), packet...)
					copy(reply[12:16], packet[16:20])
					copy(reply[16:20], packet[12:16])
					copy(reply[20:22], packet[22:24])
					copy(reply[22:24], packet[20:22])
					replies[i] = reply
					ct := m.getOrCreate(m.epoch, key, "app")
					if err := m.cachePacket(m.epoch, ct, packet); err != nil {
						b.Fatal(err)
					}
				}
				for {
					jobs, more := m.nextAuthBatch(m.epoch, 64)
					for _, ct := range jobs {
						m.completeAuth(m.epoch, ct.authID, "token", nil)
					}
					if !more {
						break
					}
				}
				var sinkMu sync.Mutex
				c := &l3TunnelConn{conntrackMgr: m, writeFrameHook: func(data []byte) error {
					sinkMu.Lock()
					valid := len(data) == 8+len("token")+1400
					sinkMu.Unlock()
					if !valid {
						return fmt.Errorf("unexpected frame size %d", len(data))
					}
					return nil
				}}
				var workers atomic.Uint64
				b.ReportAllocs()
				b.SetBytes(1400)
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					worker := workers.Add(1) - 1
					i := int(worker) % flows
					receive := mode == "receive" || mode == "mixed" && worker%2 == 0
					for pb.Next() {
						if mode == "mixed" {
							receive = !receive
						}
						if receive {
							c.refreshIncomingConntrack(replies[i])
						} else {
							parsed, err := parsePacket(header.IPv4(packets[i]))
							if err != nil {
								b.Error(err)
								return
							}
							if err := c.writePacketObserved(keys[i], "app", packets[i], parsed.observation); err != nil {
								b.Error(err)
								return
							}
						}
						i = (i + 1) % flows
					}
				})
			})
		}
	}
}

func BenchmarkConntrackTLSWrite(b *testing.B) {
	for _, count := range []int{1, 1024} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			certificateSource := httptest.NewTLSServer(nil)
			config := certificateSource.TLS.Clone()
			certificateSource.Close()
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				peer, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer peer.Close()
				server := tls.Server(peer, config)
				// This sink measures transport cost, while existing tests verify framing.
				_, err = io.Copy(io.Discard, server)
				done <- err
			}()
			client, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
			if err != nil {
				b.Fatal(err)
			}
			defer client.Close()
			defer func() {
				client.Close()
				select {
				case err := <-done:
					if err != nil {
						b.Error(err)
					}
				case <-time.After(10 * time.Second):
					b.Error("TLS sink did not stop")
				}
			}()
			m := newConntrackMgr()
			packets := make([][]byte, count)
			keys := make([]packetMeta, count)
			for i := range packets {
				packet := makeUDPPacket(uint16(10000+i), 443)
				packet = append(packet, make([]byte, 1400-len(packet))...)
				binary.BigEndian.PutUint16(packet[2:], 1400)
				binary.BigEndian.PutUint16(packet[24:], 1380)
				key, err := buildPacketMeta(packet)
				if err != nil {
					b.Fatal(err)
				}
				packets[i], keys[i] = packet, key
				ct := m.getOrCreate(m.epoch, key, "app")
				if err := m.cachePacket(m.epoch, ct, packet); err != nil {
					b.Fatal(err)
				}
			}
			for {
				jobs, more := m.nextAuthBatch(m.epoch, 64)
				for _, ct := range jobs {
					m.completeAuth(m.epoch, ct.authID, "token", nil)
				}
				if !more {
					break
				}
			}
			c := &l3TunnelConn{conntrackMgr: m, tlsConn: client}
			var worker atomic.Uint64
			b.SetBytes(1400)
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				i := int(worker.Add(1)-1) % count
				for pb.Next() {
					if err := c.WritePacket(keys[i], "app", packets[i]); err != nil {
						b.Error(err)
						return
					}
					i = (i + 1) % count
				}
			})
			b.StopTimer()
		})
	}
}

func BenchmarkConntrackClock(b *testing.B) {
	b.Run("Now", func(b *testing.B) {
		for b.Loop() {
			if time.Now().IsZero() {
				b.Fatal("zero time")
			}
		}
	})
	b.Run("Since", func(b *testing.B) {
		start := time.Now()
		for b.Loop() {
			if time.Since(start) < 0 {
				b.Fatal("clock moved backwards")
			}
		}
	})
}

func BenchmarkConntrackHitParallel(b *testing.B) {
	m := newConntrackMgr()
	now := time.Unix(1000, 0)
	m.now = func() time.Time { return now }
	keys := make([]packetMeta, 1024)
	for i := range keys {
		keys[i] = packetMeta{srcPort: uint16(i)}
		m.getOrCreate(m.epoch, keys[i], "app")
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			m.getOrCreate(0, keys[i%len(keys)], "app")
			i++
		}
	})
}
