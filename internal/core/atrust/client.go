// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/atrust/auth"
	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
	"github.com/HIkaede/hust-connect/internal/core/log"
	"github.com/HIkaede/hust-connect/internal/core/policy"
)

type SessionOptions struct {
	Username     string
	SID          string
	DeviceID     string
	MACAddresses []string
	SignKey      string
}

type ClientOptions struct {
	Context          context.Context
	Session          SessionOptions
	UnderlayDialer   UnderlayDialer
	TLSKeyLogWriter  io.Writer
	RootCAs          *x509.CertPool
	TunnelServerName string
}

type SetupOptions struct {
	ServerAddress            string
	ServerPort               int
	LoginMethod              auth.LoginMethod
	TOTPSecret               string
	ClientData               []byte
	BestNodesRefreshInterval time.Duration
	ChallengeHandler         authchallenge.Handler
	SessionRefreshInterval   time.Duration
	SaveClientData           func([]byte) error
}

type SetupStage string

const (
	SetupGateway   SetupStage = "gateway"
	SetupSignIn    SetupStage = "sign-in"
	SetupResources SetupStage = "resources"
	SetupTunnel    SetupStage = "tunnel"
)

// SetupError identifies the failing stage without requiring callers to display Err.
type SetupError struct {
	Stage SetupStage
	Err   error
}

func (e *SetupError) Error() string { return e.Err.Error() }
func (e *SetupError) Unwrap() error { return e.Err }

type Client struct {
	Username     string
	DeviceID     string
	MACAddresses []string
	ConnectionID string
	SignKey      string

	sessionMu   sync.RWMutex
	sessionErr  error
	ticket      sessionTicket
	refreshDone chan struct{}

	serverAddress   string
	ipResources     []policy.IPResource
	resourceIndex   *policy.IPIndex
	domainResources policy.DomainResources
	dnsServers      []string

	MajorNodeGroup   string
	NodeGroups       map[string]NodeGroup
	BestNodes        map[string]string
	BestNodesRWMutex sync.RWMutex

	ipMu sync.RWMutex
	ip   net.IP // Client IP

	ipUpdateMu      sync.RWMutex
	ipUpdateHandler func(net.IP) error

	l3Tunnel   *L3Tunnel
	l3TunnelMu sync.Mutex

	lifecycleCtx     context.Context
	lifecycleCancel  context.CancelCauseFunc
	setupMu          sync.Mutex
	closeOnce        sync.Once
	underlayDialer   UnderlayDialer
	tlsKeyLogWriter  io.Writer
	rootCAs          *x509.CertPool
	tunnelServerName string
	tcpTunnelZeroRTT bool
}

func NewClient(options ClientOptions) *Client {
	parent := options.Context
	if parent == nil {
		parent = context.Background()
	}
	lifecycleCtx, lifecycleCancel := context.WithCancelCause(parent)
	return &Client{
		Username:         options.Session.Username,
		ticket:           sessionTicket{sid: options.Session.SID},
		DeviceID:         options.Session.DeviceID,
		MACAddresses:     options.Session.MACAddresses,
		SignKey:          options.Session.SignKey,
		underlayDialer:   options.UnderlayDialer,
		tlsKeyLogWriter:  options.TLSKeyLogWriter,
		rootCAs:          options.RootCAs,
		tunnelServerName: options.TunnelServerName,
		lifecycleCtx:     lifecycleCtx,
		lifecycleCancel:  lifecycleCancel,
	}
}

func (c *Client) Context() context.Context {
	return c.lifecycleCtx
}

func (c *Client) Close() {
	c.closeOnce.Do(func() {
		c.lifecycleCancel(context.Canceled)
		c.setupMu.Lock()
		defer c.setupMu.Unlock()
		if c.refreshDone != nil {
			<-c.refreshDone
		}
		c.l3TunnelMu.Lock()
		tunnel := c.l3Tunnel
		c.l3TunnelMu.Unlock()
		if tunnel != nil {
			tunnel.Close()
		}
	})
}

func (c *Client) IP() (net.IP, error) {
	c.ipMu.RLock()
	defer c.ipMu.RUnlock()
	if c.ip == nil {
		return nil, errors.New("IP not available")
	}

	return append(net.IP(nil), c.ip.To4()...), nil
}

func (c *Client) setIP(ip net.IP) {
	c.ipMu.Lock()
	c.ip = append(net.IP(nil), ip...)
	c.ipMu.Unlock()
}

func (c *Client) SetIPUpdateHandler(handler func(net.IP) error) {
	c.ipUpdateMu.Lock()
	c.ipUpdateHandler = handler
	c.ipUpdateMu.Unlock()
}

func (c *Client) applyIPUpdate(ip net.IP) error {
	c.ipUpdateMu.RLock()
	handler := c.ipUpdateHandler
	c.ipUpdateMu.RUnlock()
	if handler == nil {
		return errors.New("network stack does not support virtual IP updates")
	}
	return handler(append(net.IP(nil), ip...))
}

func (c *Client) ResourceIndex() *policy.IPIndex { return c.resourceIndex }

func (c *Client) DomainResources() (policy.DomainResources, error) {
	if c.domainResources == nil {
		return nil, errors.New("domain resources not available")
	}

	return c.domainResources, nil
}

func (c *Client) DNSServers() ([]string, error) {
	if len(c.dnsServers) == 0 {
		return nil, errors.New("DNS servers not available")
	}
	return append([]string(nil), c.dnsServers...), nil
}

func randHex(n int) string {
	numBytes := (n + 1) / 2
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.ToUpper(hex.EncodeToString(b)[:n])
}

func (c *Client) CanUseTCPTunnel() bool {
	return true
}

func (c *Client) NewL3Conn() (io.ReadWriteCloser, error) {
	c.l3TunnelMu.Lock()
	tunnel := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if tunnel == nil {
		return nil, errors.New("L3 tunnel not initialized")
	}
	return tunnel.NewL3Conn()
}

func (c *Client) SetupContext(ctx context.Context, options SetupOptions) ([]byte, error) {
	c.setupMu.Lock()
	defer c.setupMu.Unlock()
	if err := c.lifecycleCtx.Err(); err != nil {
		return nil, err
	}
	setupCtx, cancelSetup := context.WithCancel(ctx)
	defer cancelSetup()
	stopLifecycleCancellation := context.AfterFunc(c.lifecycleCtx, cancelSetup)
	defer stopLifecycleCancellation()
	if err := setupCtx.Err(); err != nil {
		return nil, err
	}
	if c.underlayDialer == nil {
		return nil, errors.New("underlay dialer is required")
	}
	c.serverAddress = options.ServerAddress

	var clientAuthData auth.ClientAuthData
	if options.ClientData != nil {
		if err := json.Unmarshal(options.ClientData, &clientAuthData); err != nil {
			log.Println("Error parsing client data:", err)
			return nil, err
		}
	}
	if clientAuthData.DeviceID == "" && c.DeviceID != "" {
		clientAuthData.DeviceID = c.DeviceID
	}
	if len(clientAuthData.MACAddresses) == 0 && len(c.MACAddresses) > 0 {
		clientAuthData.MACAddresses = c.MACAddresses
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
	sess := auth.NewSessionContext(setupCtx, authServerHost, c.rootCAs, c.tlsKeyLogWriter, c.underlayDialer.DialContext)
	serverVersionInfo, manifestErr := sess.ServerVersionInfo()
	serverVersionInfo, err := resolveServerVersionInfo(clientAuthData.ServerVersionInfo, serverVersionInfo, manifestErr)
	if err != nil {
		return nil, &SetupError{Stage: SetupGateway, Err: err}
	}
	if manifestErr != nil {
		log.Printf("Failed to refresh aTrust server manifest, using cached version: %v", manifestErr)
	}
	clientAuthData.ServerVersionInfo = serverVersionInfo
	parsedServerVersion, err := auth.ParseServerVersionInfo(serverVersionInfo)
	if err != nil {
		return nil, &SetupError{Stage: SetupGateway, Err: err}
	}
	c.tcpTunnelZeroRTT = parsedServerVersion.TCPTunnelZeroRTT()
	log.Printf("aTrust TCP tunnel zero-RTT: %t", c.tcpTunnelZeroRTT)

	if clientAuthData.DeviceID == "" {
		clientAuthData.DeviceID = strings.ToLower(randHex(32))
	}
	if len(clientAuthData.MACAddresses) == 0 {
		clientAuthData.MACAddresses = []string{randMACAddress()}
	}
	c.DeviceID = clientAuthData.DeviceID
	c.MACAddresses = clientAuthData.MACAddresses

	login, err := c.loginAndPrepare(setupCtx, sess, options, clientAuthData.Cookies)
	if login.Resumed && len(clientAuthData.Cookies) > 0 && options.LoginMethod != nil && errors.Is(err, auth.ErrSessionInvalid) {
		log.Println("Saved aTrust session rejected during startup; starting a new login")
		sess = auth.NewSessionContext(setupCtx, authServerHost, c.rootCAs, c.tlsKeyLogWriter, c.underlayDialer.DialContext)
		login, err = c.loginAndPrepare(setupCtx, sess, options, nil)
	}
	if err != nil {
		return nil, err
	}
	if err := setupCtx.Err(); err != nil {
		return nil, err
	}

	clientAuthData.Cookies = login.Cookies
	authData, err := json.Marshal(clientAuthData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal client data: %w", err)
	}

	l3Tunnel, err := NewL3Tunnel(c)
	if err != nil {
		return nil, &SetupError{Stage: SetupTunnel, Err: fmt.Errorf("failed to create L3 tunnel: %w", err)}
	}
	c.l3TunnelMu.Lock()
	c.l3Tunnel = l3Tunnel
	c.l3TunnelMu.Unlock()
	if options.SaveClientData != nil {
		if err := options.SaveClientData(authData); err != nil {
			return nil, fmt.Errorf("failed to save client data: %w", err)
		}
	}
	if options.SessionRefreshInterval > 0 {
		c.startSessionRefresh(sess.Refresh, clientAuthData, options.SaveClientData, options.SessionRefreshInterval)
	}

	if options.BestNodesRefreshInterval > 0 {
		go c.updateBestNodes(c.lifecycleCtx, options.BestNodesRefreshInterval)
	}

	return authData, nil
}

func (c *Client) loginAndPrepare(ctx context.Context, sess *auth.Session, options SetupOptions, cookies []auth.Cookie) (auth.LoginResult, error) {
	c.ConnectionID = buildConnectionID(c.DeviceID)
	c.SignKey = randHex(64)
	login, err := sess.Login(options.LoginMethod, auth.LoginOptions{
		DeviceID:         c.DeviceID,
		MACAddresses:     c.MACAddresses,
		Cookies:          cookies,
		TOTPSecret:       options.TOTPSecret,
		ChallengeHandler: options.ChallengeHandler,
	})
	if err != nil {
		return login, &SetupError{Stage: SetupSignIn, Err: fmt.Errorf("aTrust login: %w", err)}
	}
	c.Username = login.Username

	resources, err := sess.ClientResource()
	if err != nil {
		return login, &SetupError{Stage: SetupResources, Err: fmt.Errorf("fetch aTrust resources: %w", err)}
	}
	snapshot, err := sess.Snapshot()
	if err != nil {
		return login, err
	}
	c.setSessionSID(snapshot.SID, nil)
	login.Cookies = snapshot.Cookies

	if err := c.parseResource(resources); err != nil {
		return login, &SetupError{Stage: SetupResources, Err: err}
	}
	bestNodes, failures := getBestNodes(ctx, c.NodeGroups, c.underlayDialer.DialContext, c.tunnelTLSConfig())
	if err := ctx.Err(); err != nil {
		return login, err
	}
	if len(bestNodes) == 0 {
		return login, &SetupError{Stage: SetupTunnel, Err: failures}
	}
	c.BestNodes = bestNodes
	if err := c.getIP(ctx); err != nil {
		return login, &SetupError{Stage: SetupTunnel, Err: err}
	}
	return login, nil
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
	if _, err := rand.Read(mac); err != nil {
		panic(err)
	}
	mac[0] = mac[0]&0xfe | 0x02 // locally administered, unicast
	return net.HardwareAddr(mac).String()
}
