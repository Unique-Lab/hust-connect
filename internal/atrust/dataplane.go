// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
)

const (
	l3Version   = 0x05
	cmdAuthReq  = 0x13
	cmdAuthResp = 0x93
	cmdDataReq  = 0x14
	cmdDataResp = 0x94
)

type tunnelIdentity struct {
	username, deviceID, connectionID string
	signKey                          [32]byte
}

// TransportSetup is the read-only gateway feed and initial transport settings.
type TransportSetup struct {
	current   func() gatewaySnapshot
	identity  tunnelIdentity
	zeroRTT   bool
	dialer    UnderlayDialer
	tunnelTLS *tls.Config
}

type TransportStats struct {
	TrackedFlows int
}

// DataPlane owns TCP tunnel dialing and on-demand L3 UDP DNS exchanges.
type DataPlane struct {
	ctx      context.Context
	setup    TransportSetup
	active   atomic.Int64
	dnsSlots chan struct{}
	cancel   context.CancelCauseFunc
}

func NewDataPlane(parent context.Context, setup *TransportSetup) *DataPlane {
	ctx, cancel := context.WithCancelCause(parent)
	return &DataPlane{ctx: ctx, setup: *setup, dnsSlots: make(chan struct{}, 32), cancel: cancel}
}

func (t *DataPlane) snapshot() gatewaySnapshot {
	if t.setup.current != nil {
		return t.setup.current()
	}
	return gatewaySnapshot{}
}

func (t *DataPlane) Done() <-chan struct{} { return t.ctx.Done() }
func (t *DataPlane) Err() error            { return context.Cause(t.ctx) }
func (t *DataPlane) Close()                { t.cancel(context.Canceled) }
func (t *DataPlane) Stats() TransportStats { return TransportStats{TrackedFlows: int(t.active.Load())} }

func (t *DataPlane) rejectHandshake(generation uint64, groupID, nodeAddr string, err error) {
	if !errors.Is(err, auth.ErrSessionInvalid) {
		return
	}
	snapshot := t.snapshot()
	if snapshot.ticket.generation != generation {
		return
	}
	if active := snapshot.nodes.nodeForGroup(groupID); active == "" || active == nodeAddr {
		t.cancel(err)
	}
}

// dialNode establishes a TLS connection to the group's active node and runs fn
// under the shared handshake deadline. Returns the open connection on success.
func (t *DataPlane) dialNode(ctx context.Context, groupID string, timeout time.Duration, fn func(sid sessionTicket, conn *tls.Conn) error) (*tls.Conn, error) {
	snapshot := t.snapshot()
	sid, err := snapshot.sessionSID()
	if err != nil {
		return nil, err
	}
	nodeAddr := snapshot.nodes.nodeForGroup(groupID)
	if nodeAddr == "" {
		return nil, fmt.Errorf("no available aTrust node for group %q", groupID)
	}
	if err := t.ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	conn, err := dialTLSContext(ctx, t.setup.dialer, "tcp", nodeAddr, t.setup.tunnelTLS)
	if err != nil {
		return nil, err
	}
	if err := withHandshakeDeadline(ctx, conn, func() error { return fn(sid, conn) }); err != nil {
		_ = conn.NetConn().Close()
		t.rejectHandshake(sid.generation, groupID, nodeAddr, err)
		return nil, err
	}
	return conn, nil
}

type fields = map[string]any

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

type authIP struct {
	Atype    int    `json:"atype"`
	Protocol int    `json:"protocol"`
	DestAddr string `json:"destAddr"`
	DestPort uint16 `json:"destPort"`
	SrcAddr  string `json:"srcAddr"`
	SrcPort  uint16 `json:"srcPort"`
}

type authRequest struct {
	SID           string   `json:"sid"`
	AppID         string   `json:"appId"`
	URL           string   `json:"url"`
	DeviceID      string   `json:"deviceId"`
	ConnectionID  string   `json:"connectionId"`
	ProcHash      string   `json:"procHash"`
	UserName      string   `json:"userName,omitempty"`
	RCAppliedInfo int      `json:"rcAppliedInfo"`
	Lang          string   `json:"lang"`
	DestAddr      string   `json:"destAddr,omitempty"`
	DestIP        string   `json:"destIP,omitempty"`
	ConntrackHash uint64   `json:"conntrackHash,omitempty"`
	IP            *authIP  `json:"ip,omitempty"`
	Env           trustEnv `json:"env"`
	XRequestSig   string   `json:"xRequestSig"`
}

var (
	l3AuthProcHash, l3AuthEnv       = tunnelEnv("hust-connect", "/usr/bin/hust-connect")
	chromeProcHash, chromeTunnelEnv = tunnelEnv("google-chrome-stable", "/usr/bin/google-chrome-stable")
	sshProcHash, sshTunnelEnv       = tunnelEnv("ssh", "/usr/bin/ssh")
)

func tunnelEnv(name, path string) (string, trustEnv) {
	hash := fmt.Sprintf("%X", sha256.Sum256([]byte(path)))
	var env trustEnv
	env.Application.Runtime.Process = trustProcess{
		Name: name, DigitalSignature: "TrustAppClosed", Platform: "Linux",
		Fingerprint: hash, Description: "TrustAppClosed", Path: path,
		Version: "TrustAppClosed", SecurityEnv: "normal",
	}
	env.Application.Runtime.ProcessTrusted = "TRUSTED"
	return hash, env
}

func marshalSignedAuth(req authRequest, signKey []byte) ([]byte, error) {
	req.XRequestSig = ""
	unsigned, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	sig := auth.Signature(signKey, unsigned)
	const tail = `"xRequestSig":""}`
	if bytes.HasSuffix(unsigned, []byte(tail)) {
		signed := unsigned[:len(unsigned)-len(tail)+len(`"xRequestSig":`)]
		signed = append(signed, '"')
		signed = append(signed, sig...)
		return append(signed, '"', '}'), nil
	}
	req.XRequestSig = sig
	return json.Marshal(req)
}

// QueryDNS sends a single UDP/53 DNS query over a dedicated L3 tunnel session.
func (t *DataPlane) QueryDNS(ctx context.Context, server netip.Addr, route L3Route, query []byte) ([]byte, error) {
	if !server.Is4() {
		return nil, errors.New("campus DNS server must be IPv4")
	}
	if len(query) < 12 || len(query) > 4096 {
		return nil, errors.New("invalid DNS query length")
	}
	if route.AppID == "" {
		return nil, fmt.Errorf("DNS server %s:53/udp is not resource: %w", server, ErrResourceNotFound)
	}
	select {
	case t.dnsSlots <- struct{}{}:
		defer func() { <-t.dnsSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var answer []byte
	conn, err := t.dialNode(ctx, route.NodeGroupID, 5*time.Second, func(sid sessionTicket, conn *tls.Conn) error {
		var err error
		answer, err = exchangeUDPDNS(conn, sid.sid, t.setup.identity, route.AppID, server, query)
		return err
	})
	if err != nil {
		return nil, err
	}
	_ = conn.NetConn().Close()
	return answer, nil
}

func exchangeUDPDNS(conn io.ReadWriter, sid string, id tunnelIdentity, appID string, server netip.Addr, query []byte) ([]byte, error) {
	sidJSON, err := json.Marshal(fields{"sid": sid})
	if err != nil {
		return nil, err
	}
	if _, err := exchange(conn, conn, "IP", []byte{l3Version, 0x01, 0xD0, 0x53, 0x00}, sidJSON,
		[]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0}, []byte{l3Version, 0xD0, 0x53, 0x00}); err != nil {
		return nil, err
	}
	vip, _, err := readBound(conn, true)
	if err != nil {
		return nil, err
	}
	var seed [2]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	srcPort := binary.BigEndian.Uint16(seed[:]) | 0xc000
	ip := authIP{Atype: 0x0800, Protocol: 17, DestAddr: server.String(), DestPort: 53, SrcAddr: vip.String(), SrcPort: srcPort}
	req := authRequest{
		SID: sid, AppID: appID, ProcHash: l3AuthProcHash, Env: l3AuthEnv,
		URL: "udp:" + net.JoinHostPort(server.String(), "53"),
		DeviceID: id.deviceID, ConnectionID: id.connectionID,
		Lang: "en-US", ConntrackHash: 1, IP: &ip,
	}
	signed, err := marshalSignedAuth(req, id.signKey[:])
	if err != nil {
		return nil, err
	}
	authPayload, err := exchange(conn, conn, "IP", []byte{l3Version, cmdAuthReq}, signed, nil, []byte{l3Version, cmdAuthResp, 0})
	if err != nil {
		return nil, err
	}
	var authResp struct{ Data struct{ ConnectToken string } }
	if err := json.Unmarshal(authPayload, &authResp); err != nil || len(authResp.Data.ConnectToken) == 0 || len(authResp.Data.ConnectToken) > 255 {
		return nil, errors.New("invalid L3 DNS connect token")
	}
	token := authResp.Data.ConnectToken
	msg := append(append([]byte{l3Version, cmdDataReq, byte(len(token))}, token...), 0, 0, 1)
	msg = binary.BigEndian.AppendUint16(msg, uint16(28+len(query)))
	packet := dnsutil.EncodeUDPIPv4(netip.AddrFrom4([4]byte(vip.To4())), server, srcPort, 53, query)
	if err := writeFull(conn, append(msg, packet...)); err != nil {
		return nil, err
	}
	var dh [2]byte
	if _, err := io.ReadFull(conn, dh[:]); err != nil || dh != [2]byte{l3Version, cmdDataResp} {
		return nil, fmt.Errorf("unexpected L3 DNS data header: %x", dh)
	}
	b, err := readSizedPayload(conn)
	if err != nil {
		return nil, err
	}
	vipAddr := netip.AddrFrom4([4]byte(vip.To4()))
	src, dst, sp, dp, payload, ok := dnsutil.DecodeUDPIPv4(b)
	if !ok || src != server || dst != vipAddr || sp != 53 || dp != srcPort || len(payload) < 12 || !bytes.Equal(payload[:2], query[:2]) {
		return nil, errors.New("invalid L3 DNS response packet")
	}
	return payload, nil
}
