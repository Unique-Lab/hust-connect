// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bufio"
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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/atrust/auth"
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

type dataFrame struct {
	payload []byte
}

var dataFramePool = sync.Pool{
	New: func() any {
		return &dataFrame{payload: make([]byte, 0, 2048)}
	},
}

type clientInfo struct {
	sidProvider      func() (sessionTicket, error)
	onSessionInvalid func(uint64, error)
	deviceID         string
	connectionID     string
}

type l3TunnelConn struct {
	addr               string
	tlsConn            *tls.Conn
	reader             *bufio.Reader
	writeMu            sync.Mutex
	incoming           chan []byte
	closeOnce          sync.Once
	closeCh            chan struct{}
	conntrackMgr       *conntrackMgr
	signKey            []byte
	info               clientInfo
	sessionGeneration  uint64
	initialVIP         []net.IP
	ready              chan struct{}
	onVIP              func([]net.IP)
	heartbeatInterval  time.Duration
	heartbeatMissLimit int32
	heartbeatMisses    int32
	authWake           chan struct{}
	writeFrameHook     func([]byte) error
	dataStream         []byte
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
	AppToken      string    `json:"appToken,omitempty"`
	URL           string    `json:"url"`
	DeviceID      string    `json:"deviceId"`
	ConnectionID  string    `json:"connectionId"`
	RCAppliedInfo int       `json:"rcAppliedInfo"`
	Lang          string    `json:"lang"`
	Env           *trustEnv `json:"env,omitempty"`
	ConntrackHash uint64    `json:"conntrackHash"`
	IP            authIP    `json:"ip"`
	Domain        string    `json:"domain,omitempty"`
	XRequestSig   string    `json:"xRequestSig"`
}

type authResponseIP struct {
	Code    int64              `json:"code"`
	Message string             `json:"message"`
	Data    authResponseIPData `json:"data"`
}

type authResponseIPData struct {
	VipType       string `json:"vipType,omitempty"`
	Vip6Type      string `json:"vip6Type,omitempty"`
	Vip4Type      string `json:"vip4Type,omitempty"`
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
	proto            int
}

type frame struct {
	cmd     byte
	status  byte
	payload []byte
}

func newL3TunnelConn(ctx context.Context, dialer UnderlayDialer, config *tls.Config, addr string, info clientInfo, signKey []byte, conntrackMgr *conntrackMgr) (*l3TunnelConn, error) {
	tlsConn, err := dialTLSContext(ctx, dialer, "tcp", addr, config)
	if err != nil {
		return nil, err
	}
	c := &l3TunnelConn{
		tlsConn:            tlsConn,
		reader:             bufio.NewReader(tlsConn),
		incoming:           make(chan []byte, 128),
		closeCh:            make(chan struct{}),
		ready:              make(chan struct{}),
		conntrackMgr:       conntrackMgr,
		signKey:            signKey,
		info:               info,
		heartbeatInterval:  defaultHeartbeatInterval,
		heartbeatMissLimit: defaultHeartbeatMissLimit,
		authWake:           make(chan struct{}, 1),
	}
	if err := withHandshakeDeadline(ctx, c.tlsConn, c.authTunnel); err != nil {
		_ = c.Close()
		return nil, err
	}

	// The owner validates node selection and installs packet-side callbacks
	// before this connection may touch the group's live conntrack or VIP.
	go func() {
		select {
		case <-c.ready:
			go c.authLoop()
			go c.heartbeatLoop()
			c.readLoop()
		case <-c.closeCh:
		}
	}()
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
		case cmdAuthResp:
			c.handleAuthResp(fr.status, fr.payload)
		case cmdSecondVipResp:
			c.handleSecondVipResp(fr.status, fr.payload)
		case cmdHeartbeatResp:
			atomic.StoreInt32(&c.heartbeatMisses, 0)
		default:
		}
	}
}

func (c *l3TunnelConn) refreshIncomingConntrack(packet []byte) {
	meta, err := buildPacketMeta(packet)
	if err != nil {
		return
	}
	meta.srcIP, meta.dstIP = meta.dstIP, meta.srcIP
	meta.srcPort, meta.dstPort = meta.dstPort, meta.srcPort
	c.conntrackMgr.observePacket(meta, packet, true)
}

func (c *l3TunnelConn) deliverIncoming(packet []byte) bool {
	select {
	case <-c.closeCh:
		return false
	default:
	}
	select {
	case c.incoming <- packet:
		return true
	case <-c.closeCh:
		return false
	default:
		return true
	}
}

func (c *l3TunnelConn) heartbeatLoop() {
	interval := c.heartbeatInterval
	if interval <= 0 {
		interval = defaultHeartbeatInterval
	}
	missLimit := c.heartbeatMissLimit
	if missLimit <= 0 {
		missLimit = defaultHeartbeatMissLimit
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			c.conntrackMgr.removeExpired()
			misses := atomic.AddInt32(&c.heartbeatMisses, 1) - 1
			if misses >= missLimit {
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
	var header [2]byte
	if _, err := io.ReadFull(c.reader, header[:]); err != nil {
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
	var err error
	fr.payload, err = readSizedPayload(c.reader)
	return fr, err
}

func (c *l3TunnelConn) ReadPacket() ([]byte, error) {
	select {
	case pkt := <-c.incoming:
		return pkt, nil
	case <-c.closeCh:
		return nil, io.EOF
	}
}

func (c *l3TunnelConn) WritePacket(meta packetMeta, appID string, pkt []byte) error {
	ct := c.conntrackMgr.getOrCreate(meta, appID)
	c.conntrackMgr.observePacket(meta, pkt, false)
	ct.sendMu.Lock()
	defer ct.sendMu.Unlock()

	token, authErr, authenticated := c.conntrackMgr.authResult(ct)
	if authenticated {
		if authErr != nil {
			return authErr
		}
		return c.writeAuthenticatedPacket(token, pkt)
	}

	err := c.conntrackMgr.cachePacket(ct, pkt)
	if errors.Is(err, errPendingPacketCacheFull) {
		return nil
	}
	if err != nil {
		return err
	}
	c.notifyAuth()
	return nil
}

func (c *l3TunnelConn) writeAuthenticatedPacket(token string, pkt []byte) error {
	if len(token) > 0xFF {
		return fmt.Errorf("l3-tunnel connect token too long: %d", len(token))
	}
	frame := getDataPayload(token, pkt)
	defer putDataPayload(frame)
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
	for {
		select {
		case <-c.authWake:
			if !c.dispatchPendingAuth() {
				return
			}
		case now := <-ticker.C:
			c.conntrackMgr.expireAuth(now, errL3TunnelAuthTimeout)
			if !c.dispatchPendingAuth() {
				return
			}
		case <-c.closeCh:
			return
		}
	}
}

func (c *l3TunnelConn) dispatchPendingAuth() bool {
	for {
		jobs, more := c.conntrackMgr.nextAuthBatch(defaultAuthBatchSize)
		for i, flow := range jobs {
			if err := c.sendAuthRequest(flow); err != nil {
				for _, unsent := range jobs[i:] {
					c.conntrackMgr.retryAuth(unsent.authID, 0)
				}
				_ = c.Close()
				return false
			}
			c.conntrackMgr.markAuthSent(flow.authID, time.Now().Add(defaultAuthTimeout))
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
	var ct *conntrack
	if resp.Data.ConntrackHash != 0 {
		ct = c.conntrackMgr.getByID(resp.Data.ConntrackHash)
	} else {
		ct = c.conntrackMgr.getByAuthResponseIP(resp.Data.IP)
	}
	if ct == nil {
		return
	}
	authID := ct.authID
	if status != 0 {
		if status == authImmediateRetryStatus {
			c.scheduleAuthRetry(authID, 0)
			return
		}
		if isRetryableAuthStatus(status) {
			c.scheduleAuthRetry(authID, defaultAuthRetryWait)
			return
		}
		c.completeAuthentication(authID, "", fmt.Errorf("auth status %d: %s", status, resp.Message))
		return
	}

	token := resp.Data.ConnectToken
	c.completeAuthentication(authID, token, nil)
}

func isRetryableAuthStatus(status byte) bool {
	return status >= authRetryStatusMin && status <= authRetryStatusMax
}

func (c *l3TunnelConn) scheduleAuthRetry(authID uint64, delay time.Duration) {
	if c.conntrackMgr.retryAuth(authID, delay) {
		c.notifyAuth()
	}
}

func (c *l3TunnelConn) handleSecondVipResp(status byte, payload []byte) {
	if status != 0 {
		return
	}
	ips := extractVIPs(payload)
	if len(ips) == 0 {
		return
	}
	if c.onVIP != nil {
		c.onVIP(ips)
	}
}

func (c *l3TunnelConn) completeAuthentication(authID uint64, token string, authErr error) {
	ct := c.conntrackMgr.getByID(authID)
	if ct == nil {
		return
	}
	ct.sendMu.Lock()
	defer ct.sendMu.Unlock()
	for _, packet := range c.conntrackMgr.completeAuth(authID, token, authErr) {
		if err := c.writeAuthenticatedPacket(token, packet); err != nil {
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

	n, err := c.tlsConn.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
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
	env := tunnelEnv("hust-connect", "/usr/bin/hust-connect")

	req := authRequestIP{
		Sid:           sid.sid,
		AppID:         ct.appID,
		URL:           url,
		DeviceID:      info.deviceID,
		ConnectionID:  info.connectionID,
		Env:           &env,
		ConntrackHash: ct.authID,
		Lang:          langFromEnv(),
		IP: authIP{
			Atype:    l3IPv4AddressType,
			Protocol: meta.proto,
			DestAddr: dst.String(),
			DestPort: meta.dstPort,
			SrcAddr:  src.String(),
			SrcPort:  meta.srcPort,
		},
		ProcHash:    env.Application.Runtime.Process.Fingerprint,
		XRequestSig: "",
	}

	unsigned, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	sig := auth.Signature(signKey, unsigned)
	req.XRequestSig = sig
	return json.Marshal(req)
}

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
	frame := dataFramePool.Get().(*dataFrame)
	payload := frame.payload[:0]
	required := 8 + len(token) + len(packet)
	if cap(payload) < required {
		payload = make([]byte, 0, required)
	}
	payload = append(payload, l3Version, cmdDataReq, byte(len(token)))
	payload = append(payload, token...)
	payload = append(payload, 0x00, 0x00, 0x01, 0x00, 0x00)
	binary.BigEndian.PutUint16(payload[len(payload)-2:], uint16(len(packet)))
	payload = append(payload, packet...)
	frame.payload = payload
	return frame
}

func putDataPayload(frame *dataFrame) {
	// Avoid retaining unexpectedly large packets in the process-wide pool.
	if cap(frame.payload) > maxPooledDataPayload {
		return
	}
	frame.payload = frame.payload[:0]
	dataFramePool.Put(frame)
}

const maxPooledDataPayload = 4096

// receiveData owns payload and keeps only an incomplete IP packet for the next frame.
func (c *l3TunnelConn) receiveData(payload []byte) bool {
	if len(c.dataStream) != 0 {
		payload = append(c.dataStream, payload...)
		c.dataStream = nil
	}
	frameLength := len(payload)
	for len(payload) > 0 {
		packetLen, valid := incomingIPLength(payload)
		if !valid {
			return true // Discard the invalid suffix and resume at the next frame.
		}
		if packetLen == 0 || len(payload) < packetLen {
			c.dataStream = payload
			return true
		}
		packet := payload[:packetLen:packetLen]
		// Ordinary one-packet frames can transfer ownership to the receive queue.
		if packetLen != frameLength || cap(payload) > 2*packetLen {
			packet = slices.Clone(packet)
		}
		c.refreshIncomingConntrack(packet)
		if !c.deliverIncoming(packet) {
			return false
		}
		payload = payload[packetLen:]
	}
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
	ips, err := exchangeL3Session(c.tlsConn, c.reader, sid.sid, false)
	if err != nil {
		if errors.Is(err, auth.ErrSessionInvalid) {
			return &l3HandshakeRejection{err, sid.generation}
		}
		return err
	}
	c.initialVIP = ips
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

func parseVirtualIPData(data []byte) []net.IP {
	var ips []net.IP
	switch len(data) {
	case 6:
		ips = append(ips, net.IPv4(data[0], data[1], data[2], data[3]))
	case 18:
		ips = append(ips, net.IP(data[:16]))
	case 22:
		ips = append(ips, net.IPv4(data[0], data[1], data[2], data[3]))
		ips = append(ips, net.IP(data[4:20]))
	}
	return ips
}

func extractVIPs(payload []byte) []net.IP {
	type virtualIPs struct {
		VIP      string `json:"vip"`
		VIP6     string `json:"vip6"`
		VIPType  any    `json:"vip_type"`
		VIP6Type any    `json:"vip6_type"`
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
	ips := make([]net.IP, 0, 2)
	if ip := net.ParseIP(values.VIP); ip != nil && ip.To4() != nil {
		ips = append(ips, ip.To4())
	}
	if ip := net.ParseIP(values.VIP6); ip != nil && ip.To4() == nil {
		ips = append(ips, ip.To16())
	}
	return ips
}

func protoName(proto int) string {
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
	lang := firstNonEmpty(
		os.Getenv("ZJU_CONNECT_LANG"),
		os.Getenv("LC_ALL"),
		os.Getenv("LC_MESSAGES"),
		os.Getenv("LANG"),
	)
	if lang == "" {
		return "en-US"
	}
	lang = strings.Split(lang, ".")[0]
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

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
