// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const (
	l3IPv4AddressType = 0x0800
	l3Version         = 0x05
	cmdAuthReq        = 0x13
	cmdAuthResp       = 0x93
	cmdDataReq        = 0x14
	cmdDataResp       = 0x94
	cmdHeartbeatReq   = 0x15
	cmdHeartbeatResp  = 0x95
	cmdSecondVipResp  = 0x96

	defaultHeartbeatInterval  = 5 * time.Second
	defaultHeartbeatMissLimit = 3
	l3FrameWriteTimeout       = 5 * time.Second
	defaultAuthTimeout        = 5 * time.Second
	defaultAuthScanInterval   = 250 * time.Millisecond
	defaultAuthRetryWait      = 10 * time.Second
	defaultAuthMaxAttempts    = 3
	defaultAuthBatchSize      = 64
	authImmediateRetryStatus  = 0x84
	authRetryStatusMin        = 0x85
	authRetryStatusMax        = 0x87
)

var errL3TunnelAuthTimeout = errors.New("l3-tunnel auth timeout")

type clientInfo struct {
	sidProvider      func() (sessionTicket, error)
	onSessionInvalid func(uint64, error)
	deviceID         string
	connectionID     string
}

type l3TunnelConn struct {
	addr              string
	tlsConn           *tls.Conn
	reader            *bufio.Reader
	writeMu           sync.Mutex
	incoming          chan *buffer.View
	closeOnce         sync.Once
	closeCh           chan struct{}
	conntrackMgr      *conntrackMgr
	epoch             uint64 // immutable after publication
	signKey           []byte
	info              clientInfo
	sessionGeneration uint64
	initialVIP        net.IP
	onVIP             func(net.IP)
	heartbeatMisses   int32
	authWake          chan struct{}
	writeFrameHook    func([]byte) error
	dataStream        *buffer.View
	header            [2]byte
}

type authIP struct {
	Atype    int    `json:"atype"`
	Protocol int    `json:"protocol"`
	DestAddr string `json:"destAddr"`
	DestPort uint16 `json:"destPort"`
	SrcAddr  string `json:"srcAddr"`
	SrcPort  uint16 `json:"srcPort"`
}

type authRequestIP struct {
	Sid           string    `json:"sid"`
	AppID         string    `json:"appId"`
	ProcHash      string    `json:"procHash,omitempty"`
	URL           string    `json:"url"`
	DeviceID      string    `json:"deviceId"`
	ConnectionID  string    `json:"connectionId"`
	RCAppliedInfo int       `json:"rcAppliedInfo"`
	Lang          string    `json:"lang"`
	Env           *trustEnv `json:"env,omitempty"`
	ConntrackHash uint64    `json:"conntrackHash"`
	IP            authIP    `json:"ip"`
	XRequestSig   string    `json:"xRequestSig"`
}

type authResponseIP struct {
	Code    int64              `json:"code"`
	Message string             `json:"message"`
	Data    authResponseIPData `json:"data"`
}

type authResponseIPData struct {
	ConntrackHash uint64 `json:"conntrackHash"`
	ConnectToken  string `json:"connectToken,omitempty"`
	IP            authIP `json:"ip"`
}

type authRequestSID struct {
	Sid string `json:"sid"`
}

type trustProcess struct {
	Name             string `json:"name"`
	DigitalSignature string `json:"digital_signature"`
	Platform         string `json:"platform"`
	Fingerprint      string `json:"fingerprint"`
	Description      string `json:"description"`
	Path             string `json:"path"`
	Version          string `json:"version"`
	SecurityEnv      string `json:"security_env"`
}

type trustEnv struct {
	Application struct {
		Runtime struct {
			Process        trustProcess `json:"process"`
			ProcessTrusted string       `json:"process_trusted"`
		} `json:"runtime"`
	} `json:"application"`
}

// packetMeta is the IPv4 tuple shared by routing, authorization and conntrack.
type packetMeta struct {
	srcIP, dstIP     [4]byte
	srcPort, dstPort uint16
	proto            uint8
}

type frame struct {
	cmd     byte
	status  byte
	payload *buffer.View
}

func newL3TunnelConn(ctx context.Context, dialer UnderlayDialer, config *tls.Config, addr string, info clientInfo, signKey []byte, conntrackMgr *conntrackMgr) (*l3TunnelConn, error) {
	tlsConn, err := dialTLSContext(ctx, dialer, "tcp", addr, config)
	if err != nil {
		return nil, err
	}
	c := &l3TunnelConn{
		tlsConn:      tlsConn,
		reader:       bufio.NewReader(tlsConn),
		closeCh:      make(chan struct{}),
		conntrackMgr: conntrackMgr,
		signKey:      signKey,
		info:         info,
		authWake:     make(chan struct{}, 1),
	}
	if err := withHandshakeDeadline(ctx, c.tlsConn, c.authTunnel); err != nil {
		_ = c.Close()
		return nil, err
	}

	return c, nil
}

func (c *l3TunnelConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closeCh)
		// The peer may have stopped reading. Close the socket without waiting
		// to write a TLS close alert before reconnecting.
		err = c.tlsConn.NetConn().Close()
	})
	return err
}

func (c *l3TunnelConn) readLoop() {
	defer func() {
		if c.dataStream != nil {
			c.dataStream.Release()
			c.dataStream = nil
		}
	}()

	for {
		fr, err := c.readFrame()
		if err != nil {
			_ = c.Close()
			return
		}

		switch fr.cmd {
		case cmdDataResp:
			if !c.receiveData(fr.payload) {
				return
			}
			continue
		case cmdAuthResp:
			c.handleAuthResp(fr.status, fr.payload.AsSlice())
		case cmdSecondVipResp:
			c.handleSecondVipResp(fr.status, fr.payload.AsSlice())
		case cmdHeartbeatResp:
			atomic.StoreInt32(&c.heartbeatMisses, 0)
		}
		fr.payload.Release()
	}
}

func (c *l3TunnelConn) refreshIncomingConntrack(packet []byte) {
	parsed, err := parsePacket(packet)
	if err != nil {
		return
	}
	meta := parsed.meta
	meta.srcIP, meta.dstIP = meta.dstIP, meta.srcIP
	meta.srcPort, meta.dstPort = meta.dstPort, meta.srcPort
	c.conntrackMgr.trackPacketObserved(c.epoch, meta, "", parsed.observation, true)
}

// A full data queue must not stall control frames on the same stream.
func (c *l3TunnelConn) deliverIncoming(packet *buffer.View) bool {
	select {
	case <-c.closeCh:
		packet.Release()
		return false
	default:
	}
	select {
	case c.incoming <- packet:
	default:
		packet.Release()
	}
	return true
}

func (c *l3TunnelConn) heartbeatLoop() {
	ticker := time.NewTicker(defaultHeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			c.conntrackMgr.removeExpired(c)
			misses := atomic.AddInt32(&c.heartbeatMisses, 1) - 1
			if misses >= defaultHeartbeatMissLimit {
				_ = c.Close()
				return
			}
			if !c.sendHeartbeat() {
				return
			}
		case <-c.closeCh:
			return
		}
	}
}

func (c *l3TunnelConn) sendHeartbeat() bool {
	if err := c.writeFrame([]byte{l3Version, cmdHeartbeatReq, 0x00, 0x00}); err != nil {
		_ = c.Close()
		return false
	}
	return true
}

func (c *l3TunnelConn) readFrame() (frame, error) {
	header := c.header[:]
	if _, err := io.ReadFull(c.reader, header); err != nil {
		return frame{}, err
	}
	if header[0] != l3Version {
		return frame{}, fmt.Errorf("unexpected L3 tunnel version 0x%02x", header[0])
	}
	fr := frame{cmd: header[1]}
	switch fr.cmd {
	case cmdAuthResp, cmdSecondVipResp:
		status, err := c.reader.ReadByte()
		if err != nil {
			return frame{}, err
		}
		fr.status = status
	case cmdDataResp, cmdHeartbeatResp:
	default:
		return frame{}, fmt.Errorf("unexpected L3 tunnel command 0x%02x", fr.cmd)
	}
	if _, err := io.ReadFull(c.reader, header); err != nil {
		return frame{}, err
	}
	size := int(binary.BigEndian.Uint16(header))
	// Only data frames continue a partial packet. Control frames can interleave.
	if fr.cmd == cmdDataResp && c.dataStream != nil {
		fr.payload, c.dataStream = c.dataStream, nil
		// TrimFront consumes space without reclaiming it. Grow from the
		// unread suffix, never from the capacity of all preceding frames.
		if fr.payload.AvailableSize() < size {
			tail := fr.payload
			fr.payload = buffer.NewView(tail.Size() + size)
			fr.payload.Write(tail.AsSlice())
			tail.Release()
		}
	} else {
		fr.payload = buffer.NewView(size)
	}
	fr.payload.Grow(size)
	data := fr.payload.AsSlice()
	data = data[len(data)-size:]
	if _, err := io.ReadFull(c.reader, data); err != nil {
		fr.payload.Release()
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return frame{}, err
	}
	return fr, nil
}

func (c *l3TunnelConn) WritePacket(meta packetMeta, appID string, pkt header.IPv4) error {
	var observation packetObservation
	if len(pkt) != 0 && pkt.FragmentOffset() == 0 {
		observation = observePacketHeader(pkt)
	}
	return c.writePacketObserved(meta, appID, pkt, observation)
}

func (c *l3TunnelConn) writePacketObserved(meta packetMeta, appID string, pkt header.IPv4, observation packetObservation) error {
	ct := c.conntrackMgr.trackPacketObserved(c.epoch, meta, appID, observation, false)
	if ct == nil {
		return net.ErrClosed
	}
	ct.sendMu.Lock()
	defer ct.sendMu.Unlock()

	token, authErr, authenticated := c.conntrackMgr.packetAuthResult(c.epoch, ct, pkt)
	if authErr != nil {
		return authErr
	}
	if authenticated {
		return c.writeAuthenticatedPacket(token, pkt)
	}
	c.notifyAuth()
	return nil
}

func (c *l3TunnelConn) writeAuthenticatedPacket(token string, pkt []byte) error {
	if len(token) > 0xFF {
		return fmt.Errorf("l3-tunnel connect token too long: %d", len(token))
	}
	frame := getDataPayload(token, pkt)
	defer framePool.Put(frame)
	return c.writeFrame(frame.payload)
}

func (c *l3TunnelConn) notifyAuth() {
	select {
	case c.authWake <- struct{}{}:
	default:
	}
}

func (c *l3TunnelConn) authLoop() {
	ticker := time.NewTicker(defaultAuthScanInterval)
	defer ticker.Stop()
	ticks := ticker.C
	for {
		select {
		case <-c.authWake:
			if ticks == nil {
				ticker.Reset(defaultAuthScanInterval)
				ticks = ticker.C
			}
		case now := <-ticks:
			if !c.conntrackMgr.expireAuth(c.epoch, now, errL3TunnelAuthTimeout) {
				ticker.Stop()
				ticks = nil
				continue
			}
		case <-c.closeCh:
			return
		}
		if !c.dispatchPendingAuth() {
			return
		}
	}
}

func (c *l3TunnelConn) dispatchPendingAuth() bool {
	for {
		jobs, more := c.conntrackMgr.nextAuthBatch(c.epoch, defaultAuthBatchSize)
		for _, flow := range jobs {
			if err := c.sendAuthRequest(flow); err != nil {
				_ = c.Close()
				return false
			}
			c.conntrackMgr.markAuthSent(c.epoch, flow.authID, time.Now().Add(defaultAuthTimeout))
		}
		if !more {
			return true
		}
	}
}

func (c *l3TunnelConn) sendAuthRequest(ct *conntrack) error {
	req, err := buildAuthRequest(c.info, c.signKey, ct)
	if err != nil {
		return err
	}
	payload, err := appendSizedPayload([]byte{l3Version, cmdAuthReq}, req)
	if err != nil {
		return err
	}
	return c.writeFrame(payload)
}

func (c *l3TunnelConn) handleAuthResp(status byte, payload []byte) {
	var resp authResponseIP
	if err := json.Unmarshal(payload, &resp); err != nil {
		return
	}
	if auth.IsSessionInvalidCode(resp.Code) {
		if c.info.onSessionInvalid != nil {
			// The gateway may omit the request ID. Every SID used on this
			// connection is at least as recent as its initial handshake.
			c.info.onSessionInvalid(c.sessionGeneration, fmt.Errorf("L3 resource authentication (code %d): %w", resp.Code, auth.ErrSessionInvalid))
		}
		// Reconnect to check the current SID when this connection spans a refresh.
		_ = c.Close()
		return
	}
	id := resp.Data.ConntrackHash
	if id == 0 {
		ct := c.conntrackMgr.getByAuthResponseIP(resp.Data.IP)
		if ct == nil {
			return
		}
		id = ct.authID
	}
	switch {
	case status == 0:
		c.completeAuthentication(id, resp.Data.ConnectToken, nil)
	case status == authImmediateRetryStatus:
		c.scheduleAuthRetry(id, 0)
	case status >= authRetryStatusMin && status <= authRetryStatusMax:
		c.scheduleAuthRetry(id, defaultAuthRetryWait)
	default:
		c.completeAuthentication(id, "", fmt.Errorf("auth status %d: %s", status, resp.Message))
	}
}

func (c *l3TunnelConn) scheduleAuthRetry(authID uint64, delay time.Duration) {
	if c.conntrackMgr.retryAuth(c.epoch, authID, delay) {
		c.notifyAuth()
	}
}

func (c *l3TunnelConn) handleSecondVipResp(status byte, payload []byte) {
	if status != 0 || c.onVIP == nil {
		return
	}
	if ip := extractVIP(payload); ip != nil {
		c.onVIP(ip)
	}
}

func (c *l3TunnelConn) completeAuthentication(authID uint64, token string, authErr error) {
	ct := c.conntrackMgr.getByID(authID)
	if ct == nil {
		return
	}
	ct.sendMu.Lock()
	defer ct.sendMu.Unlock()
	for _, packet := range c.conntrackMgr.completeAuth(c.epoch, authID, token, authErr) {
		// An earlier frame may have blocked the writer past this packet's deadline.
		if c.conntrackMgr.expiredPacket(packet, c.conntrackMgr.now()) {
			continue
		}
		if err := c.writeAuthenticatedPacket(token, packet.data); err != nil {
			_ = c.Close()
			return
		}
	}
}

func (c *l3TunnelConn) writeFrame(data []byte) error {
	if c.writeFrameHook != nil {
		return c.writeFrameHook(data)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.tlsConn.SetWriteDeadline(time.Now().Add(l3FrameWriteTimeout)); err != nil {
		return fmt.Errorf("set L3 frame deadline: %w: %w", err, net.ErrClosed)
	}

	if err := writeFull(c.tlsConn, data); err != nil {
		// A failed TLS write leaves the stream unusable. Let the caller evict it.
		return fmt.Errorf("write L3 frame: %w: %w", err, net.ErrClosed)
	}
	return nil
}

func buildAuthRequest(info clientInfo, signKey []byte, ct *conntrack) ([]byte, error) {
	sid, err := info.sidProvider()
	if err != nil {
		return nil, err
	}
	meta := ct.key
	src, dst := netip.AddrFrom4(meta.srcIP), netip.AddrFrom4(meta.dstIP)
	url := fmt.Sprintf("%s:%s:%d", protoName(meta.proto), dst, meta.dstPort)
	req := authRequestIP{
		Sid:           sid.sid,
		AppID:         ct.appID,
		URL:           url,
		DeviceID:      info.deviceID,
		ConnectionID:  info.connectionID,
		Env:           &l3AuthEnv,
		ConntrackHash: ct.authID,
		Lang:          langFromEnv(),
		IP: authIP{
			Atype:    l3IPv4AddressType,
			Protocol: int(meta.proto),
			DestAddr: dst.String(),
			DestPort: meta.dstPort,
			SrcAddr:  src.String(),
			SrcPort:  meta.srcPort,
		},
		ProcHash: l3AuthEnv.Application.Runtime.Process.Fingerprint,
	}

	unsigned, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	req.XRequestSig = auth.Signature(signKey, unsigned)
	if signed, ok := appendRequestSignature(unsigned, req.XRequestSig); ok {
		return signed, nil
	}
	return json.Marshal(req)
}

var (
	l3AuthEnv       = tunnelEnv("hust-connect", "/usr/bin/hust-connect")
	chromeTunnelEnv = tunnelEnv("google-chrome-stable", "/usr/bin/google-chrome-stable")
	sshTunnelEnv    = tunnelEnv("ssh", "/usr/bin/ssh")
)

func tunnelEnv(name, path string) trustEnv {
	var env trustEnv
	env.Application.Runtime.Process = trustProcess{
		Name:             name,
		DigitalSignature: "TrustAppClosed",
		Platform:         "Linux",
		Fingerprint:      fmt.Sprintf("%X", sha256.Sum256([]byte(path))),
		Description:      "TrustAppClosed",
		Path:             path,
		Version:          "TrustAppClosed",
		SecurityEnv:      "normal",
	}
	env.Application.Runtime.ProcessTrusted = "TRUSTED"
	return env
}

func getDataPayload(token string, packet []byte) *dataFrame {
	f := getFrame(8 + len(token) + len(packet))
	p := f.payload
	p[0], p[1], p[2] = l3Version, cmdDataReq, byte(len(token))
	copy(p[3:], token)
	tail := p[3+len(token):]
	tail[0], tail[1], tail[2] = 0, 0, 1
	binary.BigEndian.PutUint16(tail[3:], uint16(len(packet)))
	copy(tail[5:], packet)
	return f
}

// receiveData consumes the frame. Keep a partial packet for the next data frame.
func (c *l3TunnelConn) receiveData(payload *buffer.View) bool {
	for payload.Size() > 0 {
		n, valid := incomingIPLength(payload.AsSlice())
		if !valid {
			break
		}
		if n == 0 || n > payload.Size() {
			c.dataStream = payload
			return true
		}
		c.refreshIncomingConntrack(payload.AsSlice()[:n])
		// Do not pin a large frame behind a small queued packet.
		var packet *buffer.View
		switch {
		case payload.Capacity() > 4096 && 2*n < payload.Capacity():
			packet = buffer.NewViewWithData(payload.AsSlice()[:n])
		case n == payload.Size():
			return c.deliverIncoming(payload)
		default:
			packet = payload.Clone()
			packet.CapLength(n)
		}
		payload.TrimFront(n)
		if !c.deliverIncoming(packet) {
			payload.Release()
			return false
		}
	}
	payload.Release()
	return true
}

// Zero length with a valid result means the header is still incomplete.
func incomingIPLength(packet []byte) (int, bool) {
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		if len(packet) < 4 {
			return 0, true
		}
		ip := header.IPv4(packet)
		size, headerSize := int(ip.TotalLength()), int(ip.HeaderLength())
		return size, headerSize >= header.IPv4MinimumSize && size >= headerSize
	case header.IPv6Version:
		if len(packet) < 6 {
			return 0, true
		}
		return header.IPv6MinimumSize + int(header.IPv6(packet).PayloadLength()), true
	default:
		return 0, false
	}
}

func (c *l3TunnelConn) authTunnel() error {
	sid, err := c.info.sidProvider()
	if err != nil {
		return err
	}
	c.sessionGeneration = sid.generation
	vip, err := exchangeL3Session(c.tlsConn, c.reader, sid.sid, false)
	if err != nil {
		if errors.Is(err, auth.ErrSessionInvalid) {
			return &l3HandshakeRejection{err, sid.generation}
		}
		return err
	}
	c.initialVIP = vip
	return nil
}

type l3HandshakeRejection struct {
	error
	generation uint64
}

func (e *l3HandshakeRejection) Unwrap() error { return e.error }

func parseInitialVIPHeader(header []byte) (int, error) {
	if len(header) != 4 {
		return 0, fmt.Errorf("l3-tunnel invalid vip header length %d", len(header))
	}
	if header[0] != l3Version {
		return 0, fmt.Errorf("l3-tunnel unexpected vip version: %02x", header[0])
	}
	if header[1] != 0 {
		return 0, fmt.Errorf("l3-tunnel vip status %d", header[1])
	}
	switch header[3] {
	case 1:
		return 6, nil
	case 4:
		return 18, nil
	case 5:
		return 22, nil
	default:
		return 0, fmt.Errorf("l3-tunnel unsupported vip address type %d", header[3])
	}
}

func extractVIP(payload []byte) net.IP {
	type virtualIPs struct {
		VIP  string `json:"vip"`
		VIP6 string `json:"vip6"`
	}
	var resp struct {
		virtualIPs
		Data virtualIPs `json:"data"`
	}
	if err := json.Unmarshal(payload, &resp); err != nil {
		return nil
	}
	values := resp.virtualIPs
	if values.VIP == "" && values.VIP6 == "" {
		values = resp.Data
	}
	return net.ParseIP(values.VIP).To4()
}

func protoName(proto uint8) string {
	switch proto {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmp6"
	default:
		return "ip"
	}
}

func langFromEnv() string {
	lang := cmp.Or(
		os.Getenv("ZJU_CONNECT_LANG"),
		os.Getenv("LC_ALL"),
		os.Getenv("LC_MESSAGES"),
		os.Getenv("LANG"),
		"en-US",
	)
	lang, _, _ = strings.Cut(lang, ".")
	lang = strings.ReplaceAll(lang, "_", "-")
	if len(lang) == 2 {
		lang = strings.ToLower(lang)
		return lang + "-" + strings.ToUpper(lang)
	}
	if parts := strings.Split(lang, "-"); len(parts) == 2 {
		return strings.ToLower(parts[0]) + "-" + strings.ToUpper(parts[1])
	}
	return lang
}
