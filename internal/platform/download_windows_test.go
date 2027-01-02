// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package platform

import (
	"encoding/binary"
	"sort"
	"strconv"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

type downloadSink struct {
	*queuedPackets
	buf      [deviceMTU]byte
	received int
	samples  []int64
	clock    *windows.LazyProc
	tick     int64
}

func (s *downloadSink) AllocateSendPacket(n int) ([]byte, error) { return s.buf[:n], nil }
func (s *downloadSink) SendPacket(p []byte) {
	s.received++
	if len(s.samples) < cap(s.samples) && p[1] == 1 {
		s.clock.Call(uintptr(unsafe.Pointer(&s.tick)))
		s.samples = append(s.samples, s.tick-int64(binary.LittleEndian.Uint64(p[2:])))
	}
}

func processCPU(b *testing.B) float64 {
	var create, exit, k, u windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &create, &exit, &k, &u); err != nil {
		b.Fatal(err)
	}
	return float64((uint64(k.HighDateTime)+uint64(u.HighDateTime))<<32+uint64(k.LowDateTime)+uint64(u.LowDateTime)) / 1e7
}

// BenchmarkDownload exercises the desktop pipe and helper pump with a synthetic
// send ring. Mixed traffic timestamps one 64-byte probe per 64 packets.
func BenchmarkDownload(b *testing.B) {
	for _, size := range []int{64, 512, deviceMTU, 0} {
		name := strconv.Itoa(size)
		if size == 0 {
			name = "mixed"
		}
		b.Run(name, func(b *testing.B) {
			a, c := framePipe(b)
			q, _ := newQueue(b, 0, 20)
			kernel := windows.NewLazySystemDLL("kernel32.dll")
			clock := kernel.NewProc("QueryPerformanceCounter")
			var freq, start int64
			kernel.NewProc("QueryPerformanceFrequency").Call(uintptr(unsafe.Pointer(&freq)))
			s := &downloadSink{queuedPackets: q, clock: clock}
			n := size
			if n == 0 {
				n = deviceMTU
				s.samples = make([]int64, 0, (b.N+63)/64)
			}
			p := make([]byte, n)
			p[0] = 0x45
			probe := make([]byte, 64)
			probe[0] = 0x45
			probe[1] = 1
			done := make(chan error, 1)
			go func() { done <- pump(c.conn, s) }()
			writer, _ := any(a).(interface{ WritePackets([][]byte) error })
			var packets [pipeBatchSize][]byte
			b.SetBytes(int64(n))
			b.ReportAllocs()
			b.ResetTimer()
			cpu := processCPU(b)
			for i := 0; i < b.N; {
				count := min(len(packets), b.N-i)
				for j := 0; j < count; j++ {
					packets[j] = p
					if size == 0 && (i+j)%64 == 0 {
						clock.Call(uintptr(unsafe.Pointer(&start)))
						binary.LittleEndian.PutUint64(probe[2:], uint64(start))
						packets[j] = probe
					}
				}
				if writer != nil {
					if err := writer.WritePackets(packets[:count]); err != nil {
						b.Fatal(err)
					}
				} else {
					for _, data := range packets[:count] {
						if _, err := a.Write(data); err != nil {
							b.Fatal(err)
						}
					}
				}
				i += count
			}
			a.conn.Close()
			if err := <-done; err != nil || s.received != b.N {
				b.Fatal(err, s.received, b.N)
			}
			b.StopTimer()
			total := int64(b.N)*int64(n) - int64(len(s.samples))*int64(n-64)
			b.ReportMetric((processCPU(b)-cpu)*(1<<30)/float64(total), "CPU-s/GiB")
			if len(s.samples) > 0 {
				sort.Slice(s.samples, func(i, j int) bool { return s.samples[i] < s.samples[j] })
				b.ReportMetric(float64(s.samples[len(s.samples)*99/100])*1e6/float64(freq), "us/p99")
				b.ReportMetric(float64(total)/b.Elapsed().Seconds()/1e6, "MB/s")
			}
		})
	}
}
