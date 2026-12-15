package atrust

import (
	"fmt"
	"testing"
	"time"
)

func pendingAuthFlows(t testing.TB, n int) (*conntrackMgr, []*conntrack) {
	t.Helper()
	m := newConntrackMgr()
	now := time.Unix(1000, 0)
	m.now = func() time.Time { return now }
	flows := make([]*conntrack, n)
	for i := range flows {
		ct := m.getOrCreate(m.epoch, packetMeta{srcPort: uint16(i)}, "app")
		if err := m.cachePacket(m.epoch, ct, []byte{1}); err != nil {
			t.Fatal(err)
		}
		flows[i] = ct
	}
	return m, flows
}

func TestAuthBatchContinuation(t *testing.T) {
	for _, action := range []string{"none", "complete", "retry", "timeout", "epoch", "append", "cache", "expire"} {
		t.Run(action, func(t *testing.T) {
			m, flows := pendingAuthFlows(t, 193)
			if action == "cache" {
				// An empty queue before the continuation point later becomes ready.
				m.mu.Lock()
				m.trimPendingLocked(flows[0], m.now().Add(maxPendingAge))
				m.mu.Unlock()
			}
			first, more := m.nextAuthBatch(m.epoch, 64)
			if len(first) != 64 || !more {
				t.Fatalf("first batch = %d, %v", len(first), more)
			}
			want := make(map[uint64]bool)
			for _, ct := range flows {
				if !ct.authStarted && len(ct.pending) != 0 {
					want[ct.authID] = true
				}
			}
			switch action {
			case "complete":
				m.completeAuth(m.epoch, first[0].authID, "token", nil)
			case "retry":
				if !m.retryAuth(m.epoch, first[0].authID, 0) {
					t.Fatal("retry rejected")
				}
				want[first[0].authID] = true
			case "timeout":
				m.markAuthSent(m.epoch, first[0].authID, m.now())
				m.expireAuth(m.epoch, m.now(), errL3TunnelAuthTimeout)
				want[first[0].authID] = true
			case "expire":
				flows[100].expiresAt = m.now()
				delete(want, flows[100].authID)
			case "cache":
				if err := m.cachePacket(m.epoch, flows[0], []byte{2}); err != nil {
					t.Fatal(err)
				}
				want[flows[0].authID] = true
			case "epoch":
				m.advanceEpoch()
				for _, ct := range first {
					want[ct.authID] = true
				}
			case "append":
				ct := m.getOrCreate(m.epoch, packetMeta{srcPort: 65535}, "app")
				if err := m.cachePacket(m.epoch, ct, []byte{1}); err != nil {
					t.Fatal(err)
				}
				want[ct.authID] = true
			}
			for calls := 0; ; calls++ {
				if calls > 10 {
					t.Fatal("batch scan did not finish")
				}
				batch, more := m.nextAuthBatch(m.epoch, 64)
				for _, ct := range batch {
					if !want[ct.authID] {
						t.Fatalf("unexpected or duplicate auth ID %d", ct.authID)
					}
					delete(want, ct.authID)
				}
				if !more {
					break
				}
			}
			if len(want) != 0 {
				t.Fatalf("missed %d flows", len(want))
			}
		})
	}
}

func BenchmarkAuthBatchBurst(b *testing.B) {
	for _, size := range []int{128, 1024, 8192} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			m, flows := pendingAuthFlows(b, size)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				// Model a reconnect, which reclaims unfinished requests for dispatch.
				m.advanceEpoch()
				count := 0
				for {
					batch, more := m.nextAuthBatch(m.epoch, 64)
					count += len(batch)
					if !more {
						break
					}
				}
				if count != len(flows) {
					b.Fatalf("dispatched %d flows", count)
				}
			}
		})
	}
}
