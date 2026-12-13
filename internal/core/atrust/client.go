// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

type ControlOptions struct {
	Context          context.Context
	UnderlayDialer   UnderlayDialer
	RootCAs          *x509.CertPool
	TunnelServerName string
}

type SetupOptions struct {
	OnStage                  func(SetupStage) error
	ServerAddress            string
	ServerPort               int
	LoginMethod              auth.LoginMethod
	ClientData               []byte
	BestNodesRefreshInterval time.Duration
	ChallengeHandler         authchallenge.Handler
	SessionRefreshInterval   time.Duration
	SaveClientData           func(data []byte, resumed bool) error
}

var ErrInvalidClientData = errors.New("invalid saved session format. Move the session file aside and sign in again")

func (o SetupOptions) report(ctx context.Context, stage SetupStage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if o.OnStage != nil {
		if err := o.OnStage(stage); err != nil {
			return err
		}
	}
	return ctx.Err()
}

type SetupStage string

const (
	SetupGateway   SetupStage = "gateway"
	SetupSignIn    SetupStage = "sign-in"
	SetupResources SetupStage = "resources"
	SetupProbe     SetupStage = "probe"
	SetupTunnel    SetupStage = "tunnel"
)

// SetupError identifies the failing stage without requiring callers to display Err.
type SetupError struct {
	Stage SetupStage
	Err   error
}

func (e *SetupError) Error() string { return e.Err.Error() }
func (e *SetupError) Unwrap() error { return e.Err }

// Control owns authentication, saved state and immutable transport snapshots.
type Control struct {
	publicationMu sync.Mutex // serializes gateway snapshot writers with local transport publication
	current       atomic.Pointer[gatewaySnapshot]
	nodesChanged  chan struct{}

	lifecycleCtx       context.Context
	lifecycleCancel    context.CancelCauseFunc
	setupMu            sync.Mutex
	ready              bool
	workers            sync.WaitGroup
	refresh            atomic.Pointer[RefreshSnapshot]
	lastNodeRefresh    atomic.Pointer[time.Time]
	gatewayCheckFailed atomic.Bool
	underlayDialer     UnderlayDialer
	rootCAs            *x509.CertPool
	tunnelServerName   string
}

func NewControl(options ControlOptions) *Control {
	parent := options.Context
	if parent == nil {
		parent = context.Background()
	}
	lifecycleCtx, lifecycleCancel := context.WithCancelCause(parent)
	return &Control{
		nodesChanged:     make(chan struct{}, 1),
		underlayDialer:   options.UnderlayDialer,
		rootCAs:          options.RootCAs,
		tunnelServerName: options.TunnelServerName,
		lifecycleCtx:     lifecycleCtx,
		lifecycleCancel:  lifecycleCancel,
	}
}

func (c *Control) Context() context.Context {
	return c.lifecycleCtx
}

func (c *Control) Close() {
	c.lifecycleCancel(context.Canceled)
	c.setupMu.Lock()
	defer c.setupMu.Unlock()
	c.workers.Wait()
}

func (c *Control) SetupContext(ctx context.Context, options SetupOptions) (*ClientResource, *TransportSetup, error) {
	c.setupMu.Lock()
	defer c.setupMu.Unlock()
	if err := c.lifecycleCtx.Err(); err != nil {
		return nil, nil, err
	}
	setupCtx, cancelSetup := context.WithCancel(ctx)
	defer cancelSetup()
	stopLifecycleCancellation := context.AfterFunc(c.lifecycleCtx, cancelSetup)
	defer stopLifecycleCancellation()
	if err := setupCtx.Err(); err != nil {
		return nil, nil, err
	}
	if c.underlayDialer == nil {
		return nil, nil, errors.New("underlay dialer is required")
	}
	if c.ready {
		return nil, nil, errors.New("aTrust control already started")
	}

	var clientAuthData auth.ClientAuthData
	if options.ClientData != nil {
		var saved *auth.ClientAuthData
		if err := json.Unmarshal(options.ClientData, &saved); err != nil || saved == nil {
			return nil, nil, ErrInvalidClientData
		}
		clientAuthData = *saved
	}
	var authServerHost string
	if options.ServerPort == 443 {
		authServerHost = options.ServerAddress
		if strings.Contains(authServerHost, ":") {
			authServerHost = "[" + authServerHost + "]"
		}
	} else {
		authServerHost = net.JoinHostPort(options.ServerAddress, strconv.Itoa(options.ServerPort))
	}
	clientAuthData = scopeClientAuthData(clientAuthData, authServerHost)
	sess := auth.NewSessionContext(setupCtx, authServerHost, c.rootCAs, c.underlayDialer.DialContext)
	defer func() { sess.CloseIdleConnections() }()
	if err := options.report(setupCtx, SetupGateway); err != nil {
		return nil, nil, err
	}
	serverVersionInfo, manifestErr := sess.ServerVersionInfo()
	serverVersionInfo, err := resolveServerVersionInfo(clientAuthData.ServerVersionInfo, serverVersionInfo, manifestErr)
	if err != nil {
		return nil, nil, &SetupError{Stage: SetupGateway, Err: err}
	}
	if manifestErr != nil {
		log.Warnf("gateway", "Failed to refresh aTrust server manifest, using cached version: %v", manifestErr)
	}
	clientAuthData.ServerVersionInfo = serverVersionInfo
	parsedServerVersion, err := auth.ParseServerVersionInfo(serverVersionInfo)
	if err != nil {
		return nil, nil, &SetupError{Stage: SetupGateway, Err: err}
	}
	zeroRTT := parsedServerVersion.TCPTunnelZeroRTT()
	log.Infof("gateway", "aTrust TCP tunnel zero-RTT: %t", zeroRTT)

	if clientAuthData.DeviceID == "" {
		var deviceID [16]byte
		rand.Read(deviceID[:])
		clientAuthData.DeviceID = hex.EncodeToString(deviceID[:])
	}
	if len(clientAuthData.MACAddresses) == 0 {
		clientAuthData.MACAddresses = []string{randMACAddress()}
	}
	tls := c.tunnelTLSConfig()
	login, prepared, err := c.loginAndPrepare(setupCtx, sess, options, clientAuthData, tls)
	if login.Resumed && len(clientAuthData.Cookies) > 0 && options.LoginMethod != nil && errors.Is(err, auth.ErrSessionInvalid) {
		log.Warnf("gateway", "Saved aTrust session rejected during startup; starting a new login")
		sess.CloseIdleConnections()
		sess = auth.NewSessionContext(setupCtx, authServerHost, c.rootCAs, c.underlayDialer.DialContext)
		clientAuthData.Cookies = nil
		login, prepared, err = c.loginAndPrepare(setupCtx, sess, options, clientAuthData, tls)
	}
	if err != nil {
		return nil, nil, err
	}
	if err := setupCtx.Err(); err != nil {
		return nil, nil, err
	}

	clientAuthData.Cookies = login.Cookies
	if err := saveSession(clientAuthData, options.SaveClientData, login.Resumed); err != nil {
		return nil, nil, fmt.Errorf("failed to save client data: %w", err)
	}
	// Setup owns the first publication. No transport or refresh worker can
	// see a ticket before its corresponding nodes are available.
	c.current.Store(&gatewaySnapshot{ticket: sessionTicket{prepared.sid, 1}, nodes: prepared.nodes})
	if options.SessionRefreshInterval > 0 {
		c.startSessionRefresh(sess.Refresh, clientAuthData, options.SaveClientData, options.SessionRefreshInterval)
	}

	if options.BestNodesRefreshInterval > 0 {
		c.startNodeRefresh(prepared.resources.nodes, tls, options.BestNodesRefreshInterval)
	}
	c.ready = true
	return prepared.resources, &TransportSetup{
		ctx: c.Context(), snapshot: c.snapshot, withSnapshot: c.withSnapshot, nodesChanged: c.nodesChanged,
		rejectSession: c.invalidateSession, rejectHandshake: c.invalidateTunnelSession,
		vip: prepared.vip, identity: prepared.identity, zeroRTT: zeroRTT, dialer: c.underlayDialer, tunnelTLS: tls,
	}, nil
}

type preparedSession struct {
	resources *ClientResource
	identity  tunnelIdentity
	vip       net.IP
	sid       string
	nodes     nodeSnapshot
}

func (c *Control) loginAndPrepare(ctx context.Context, sess *auth.Session, options SetupOptions, data auth.ClientAuthData, tunnelTLS *tls.Config) (auth.LoginResult, preparedSession, error) {
	// Retain the warning through retries and refreshes for this connection.
	sess.OnGatewayCheckFailure = func() { c.gatewayCheckFailed.Store(true) }
	if err := options.report(ctx, SetupSignIn); err != nil {
		return auth.LoginResult{}, preparedSession{}, err
	}
	login, err := sess.Login(options.LoginMethod, auth.LoginOptions{
		DeviceID:         data.DeviceID,
		MACAddresses:     data.MACAddresses,
		Cookies:          data.Cookies,
		ChallengeHandler: options.ChallengeHandler,
	})
	if err != nil {
		return login, preparedSession{}, &SetupError{Stage: SetupSignIn, Err: fmt.Errorf("aTrust login: %w", err)}
	}
	if err := options.report(ctx, SetupResources); err != nil {
		return login, preparedSession{}, err
	}
	raw, err := sess.ClientResource()
	if err != nil {
		return login, preparedSession{}, &SetupError{Stage: SetupResources, Err: fmt.Errorf("fetch aTrust resources: %w", err)}
	}
	snapshot, err := sess.Snapshot()
	if err != nil {
		return login, preparedSession{}, err
	}
	login.Cookies = snapshot.Cookies
	resources, err := ParseResource(raw, options.ServerAddress)
	if err != nil {
		return login, preparedSession{}, &SetupError{Stage: SetupResources, Err: err}
	}
	catalog := resources.nodes
	if err := options.report(ctx, SetupProbe); err != nil {
		return login, preparedSession{}, err
	}
	nodes, failures := c.probeNodes(ctx, catalog, tunnelTLS, nil)
	if err := ctx.Err(); err != nil {
		return login, preparedSession{}, err
	}
	if len(nodes) == 0 {
		return login, preparedSession{}, &SetupError{Stage: SetupTunnel, Err: failures}
	}
	selected := nodeSnapshot{major: catalog.major, addresses: nodes}
	if err := options.report(ctx, SetupTunnel); err != nil {
		return login, preparedSession{}, err
	}
	vip, err := initialVIP(ctx, c.underlayDialer, tunnelTLS, selected, snapshot.SID)
	if err != nil {
		return login, preparedSession{}, &SetupError{Stage: SetupTunnel, Err: err}
	}
	identity := tunnelIdentity{username: login.Username, deviceID: data.DeviceID, connectionID: buildConnectionID(data.DeviceID)}
	rand.Read(identity.signKey[:])
	return login, preparedSession{resources: resources, identity: identity, vip: vip, sid: snapshot.SID, nodes: selected}, nil
}

func resolveServerVersionInfo(cached, fetched []byte, fetchErr error) ([]byte, error) {
	if fetchErr == nil {
		return fetched, nil
	}
	if len(cached) == 0 {
		return nil, fmt.Errorf("failed to acquire aTrust server manifest: %w", fetchErr)
	}
	return cached, nil
}

func buildConnectionID(deviceID string) string {
	sum := md5.Sum([]byte(deviceID))
	return fmt.Sprintf("%X-%d", sum, time.Now().UnixMicro())
}

func randMACAddress() string {
	mac := make([]byte, 6)
	rand.Read(mac)
	mac[0] = mac[0]&0xfe | 0x02 // locally administered, unicast
	return net.HardwareAddr(mac).String()
}
