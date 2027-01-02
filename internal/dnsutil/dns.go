// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package dnsutil

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

func WriteFull(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func ReadTCPFrame(r io.Reader, buf []byte) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if buf == nil {
		buf = make([]byte, n)
	} else if n > len(buf) {
		return nil, io.ErrShortBuffer
	}
	_, err := io.ReadFull(r, buf[:n])
	return buf[:n], err
}

func ipChecksum(ip []byte) {
	binary.BigEndian.PutUint16(ip[10:], 0)
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 65535 {
		sum = sum&65535 + sum>>16
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
}

// WriteUDPIPv4Header writes a 28-byte IPv4/UDP header into dst[:28].
func WriteUDPIPv4Header(dst []byte, srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payloadLen int) {
	pktLen := 28 + payloadLen
	clear(dst[:28])
	dst[0], dst[8], dst[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(dst[2:], uint16(pktLen))
	src4, dst4 := srcIP.As4(), dstIP.As4()
	copy(dst[12:16], src4[:])
	copy(dst[16:20], dst4[:])
	ipChecksum(dst[:20])
	binary.BigEndian.PutUint16(dst[20:], srcPort)
	binary.BigEndian.PutUint16(dst[22:], dstPort)
	binary.BigEndian.PutUint16(dst[24:], uint16(8+payloadLen))
}

func EncodeUDPIPv4(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	pktLen := 28 + len(payload)
	if pktLen > 65535 {
		return nil
	}
	b := make([]byte, pktLen)
	WriteUDPIPv4Header(b, srcIP, dstIP, srcPort, dstPort, len(payload))
	copy(b[28:], payload)
	return b
}

// DecodeUDPIPv4 validates an unfragmented IPv4/UDP packet and returns its
// addresses, ports, and payload slice.
func DecodeUDPIPv4(b []byte) (src, dst netip.Addr, srcPort, dstPort uint16, payload []byte, ok bool) {
	if len(b) < 28 || b[0] != 0x45 || b[9] != 17 || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
		return netip.Addr{}, netip.Addr{}, 0, 0, nil, false
	}
	totalLen := int(binary.BigEndian.Uint16(b[2:]))
	udpLen := int(binary.BigEndian.Uint16(b[24:]))
	if totalLen != len(b) || udpLen < 8 || udpLen != totalLen-20 {
		return netip.Addr{}, netip.Addr{}, 0, 0, nil, false
	}
	src = netip.AddrFrom4([4]byte(b[12:16]))
	dst = netip.AddrFrom4([4]byte(b[16:20]))
	return src, dst, binary.BigEndian.Uint16(b[20:]), binary.BigEndian.Uint16(b[22:]), b[28 : 20+udpLen], true
}

// A trailing dot marks an absolute name; two or more are malformed.
func NormalizeHostname(host string) string {
	host = strings.TrimSpace(host)
	if strings.HasSuffix(host, "..") {
		return ""
	}
	lower := true
	for i := range len(host) {
		c := host[i]
		if (c >= 'A' && c <= 'Z') || c >= 0x80 {
			lower = false
			break
		}
	}
	if lower {
		return strings.TrimSuffix(host, ".")
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// DNSNegative preserves the wire result lost by net.DNSError.IsNotFound.
type DNSNegative struct {
	Code dnsmessage.RCode
	Err  error
}

func (e *DNSNegative) Error() string { return e.Err.Error() }
func (e *DNSNegative) Unwrap() error { return e.Err }

// LookupRCode returns a negative answer when every attempted transport and server
// agrees. A timeout, authorization failure or conflicting reply is inconclusive.
func LookupRCode(err error) dnsmessage.RCode {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		errs := joined.Unwrap()
		if len(errs) == 0 {
			return dnsmessage.RCodeServerFailure
		}
		code := LookupRCode(errs[0])
		for _, child := range errs[1:] {
			if LookupRCode(child) != code {
				return dnsmessage.RCodeServerFailure
			}
		}
		return code
	}
	if negative, ok := err.(*DNSNegative); ok {
		return negative.Code
	}
	if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary {
		return dnsmessage.RCodeNameError
	}
	if cause := errors.Unwrap(err); cause != nil {
		return LookupRCode(cause)
	}
	return dnsmessage.RCodeServerFailure
}

// IsNegativeAnswer reports a conclusive NXDOMAIN or NODATA response across
// every attempted server and transport.
func IsNegativeAnswer(err error) bool {
	code := LookupRCode(err)
	return code == dnsmessage.RCodeNameError || code == dnsmessage.RCodeSuccess
}
