// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	mathrand "math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/log"
)

const (
	UserAgent    = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) aTrustTray/2.4.10.50 Chrome/83.0.4103.94 Electron/9.0.2 Safari/537.36 aTrustTray-Linux-Plat-Ubuntu-x64 SPCClientType"
	maxAuthSteps = 8
)

func sharedParams() url.Values {
	return url.Values{"clientType": {"SDPClient"}, "platform": {"Linux"}, "lang": {"en-US"}}
}

type Cookie struct {
	Host   string `json:"host"`
	Scheme string `json:"scheme"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

type ClientAuthData struct {
	Gateway           string          `json:"gateway,omitempty"`
	Cookies           []Cookie        `json:"cookies"`
	DeviceID          string          `json:"device_id"`
	MACAddresses      []string        `json:"mac_addresses,omitempty"`
	ServerVersionInfo json.RawMessage `json:"server_version_info,omitempty"`
}

type ServerVersionInfo struct {
	Code int `json:"code"`
	Data struct {
		Capacities struct {
			ZeroRTT struct {
				Version string `json:"version"`
			} `json:"zeroRTT"`
		} `json:"capacities"`
		Options struct {
			Tun0RTT struct {
				Enable bool `json:"enable"`
			} `json:"tun0rtt"`
		} `json:"options"`
	} `json:"data"`
}

func ParseServerVersionInfo(data []byte) (ServerVersionInfo, error) {
	var info ServerVersionInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return info, fmt.Errorf("failed to parse aTrust server manifest: %w", err)
	}
	if info.Code != 0 {
		return info, fmt.Errorf("aTrust server manifest failed with code %d", info.Code)
	}
	return info, nil
}

func (i ServerVersionInfo) TCPTunnelZeroRTT() bool {
	return i.Data.Capacities.ZeroRTT.Version != "" && i.Data.Options.Tun0RTT.Enable
}

type Session struct {
	// OnGatewayCheckFailure reports an application-layer warning. Transport
	// certificate errors still terminate the request before this check.
	OnGatewayCheckFailure func()
	ctx                   context.Context
	client                *http.Client
	deviceID              string
	macAddresses          []string
	signKey               []byte

	baseHost string
	baseURL  string

	rid       string
	env       string
	csrfToken string
	ticket    string
}

type underlayDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func NewSessionContext(ctx context.Context, server string, roots *x509.CertPool, underlay underlayDialer, cachePath string) *Session {
	if underlay == nil {
		underlay = &net.Dialer{}
	}
	tr := &http.Transport{TLSClientConfig: gatewayTLSConfig(ctx, server, roots, issuerDialer(underlay), cachePath), DialContext: underlay.DialContext, IdleConnTimeout: 90 * time.Second}
	jar, _ := cookiejar.New(nil)
	httpClient := &http.Client{Transport: tr, Jar: jar, Timeout: 20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
				return fmt.Errorf("unexpected aTrust redirect origin")
			}
			if len(via) >= 10 {
				return fmt.Errorf("too many aTrust redirects")
			}
			return nil
		},
	}

	return &Session{
		ctx:      ctx,
		client:   httpClient,
		baseHost: server,
		baseURL:  "https://" + server,
		rid:      base64.StdEncoding.EncodeToString([]byte(server)),
	}
}

func (s *Session) CloseIdleConnections() {
	s.client.CloseIdleConnections()
}

type AuthInfo struct {
	LoginDomain string `json:"loginDomain"`
	AuthType    string `json:"authType"`
	LoginURL    string `json:"loginUrl"`
}

type LoginOptions struct {
	DeviceID         string
	MACAddresses     []string
	Cookies          []Cookie
	ChallengeHandler authchallenge.Handler
}

type LoginResult struct {
	Resumed  bool
	Username string
	SID      string
	Cookies  []Cookie
}

// LoginMethod selects the method for the HUST OAuth2 login.
type LoginMethod func([]AuthInfo) (AuthInfo, error)

func traceID() string {
	var hexes [8]byte
	for i := range hexes {
		hexes[i] = "0123456789abcdef"[mathrand.Intn(16)]
	}
	return string(hexes[:])
}

func (s *Session) continueAuth(step authStep) error {
	for range maxAuthSteps {
		if step.Service == "" {
			return nil
		}
		var err error
		step, err = s.requestStep(step)
		if err != nil {
			return err
		}
	}

	return fmt.Errorf("authentication chain exceeded %d steps", maxAuthSteps)
}

func (s *Session) Login(method LoginMethod, opts LoginOptions) (LoginResult, error) {
	for _, cookie := range opts.Cookies {
		c := &http.Cookie{Name: cookie.Name, Value: cookie.Value}
		s.client.Jar.SetCookies(&url.URL{Host: cookie.Host, Scheme: cookie.Scheme}, []*http.Cookie{c})
	}
	s.deviceID = opts.DeviceID
	s.macAddresses = opts.MACAddresses
	s.env = base64.StdEncoding.EncodeToString([]byte(`{"deviceId":"` + opts.DeviceID + `"}`))

	resuming := len(opts.Cookies) > 0
	result, authInfoList, err := s.loginState(resuming)
	if errors.Is(err, ErrSessionInvalid) && resuming && method != nil {
		log.Warnf("auth", "Saved aTrust session expired; starting a new login")
		s.client.Jar, _ = cookiejar.New(nil)
		result, authInfoList, err = s.loginState(false)
	}
	if err != nil {
		return LoginResult{}, err
	}
	if result != nil {
		return *result, nil
	}

	if method == nil {
		return LoginResult{}, fmt.Errorf("login method is nil, but user is not logged in")
	}
	authInfo, err := method(authInfoList)
	if err != nil {
		return LoginResult{}, err
	}
	log.Infof("auth", "Starting aTrust OAuth2 login in domain %q", authInfo.LoginDomain)
	if err := s.loginOAuth2(authInfo, opts.ChallengeHandler); err != nil {
		return LoginResult{}, err
	}

	if err := s.reportEnv(); err != nil {
		return LoginResult{}, err
	}

	if err := s.continueAuth(authStep{Service: "auth/authCheck"}); err != nil {
		return LoginResult{}, err
	}

	return s.finishLogin(false)
}

func (s *Session) loginState(resuming bool) (*LoginResult, []AuthInfo, error) {
	isLogin, methods, err := s.authConfig(s.ctx, authDiscovery)
	if err != nil {
		return nil, nil, err
	}
	if isLogin != 1 {
		if resuming {
			if isLogin == 0 {
				return nil, nil, ErrSessionInvalid
			}
			return nil, nil, fmt.Errorf("authConfig returned invalid login state")
		}
		return nil, methods, nil
	}
	result, err := s.finishLogin(resuming)
	return &result, nil, err
}

func (s *Session) finishLogin(resumed bool) (LoginResult, error) {
	username, err := s.onlineInfo()
	if err != nil {
		return LoginResult{}, err
	}
	result, err := s.Snapshot()
	if err != nil {
		return LoginResult{}, err
	}
	result.Username, result.Resumed = username, resumed
	return result, nil
}

// Snapshot must be taken after the last HTTP response, which may replace sid.
func (s *Session) Snapshot() (LoginResult, error) {
	var result LoginResult
	for _, cookie := range s.client.Jar.Cookies(&url.URL{Host: s.baseHost, Scheme: "https"}) {
		if cookie.Name == "sid" {
			result.SID = cookie.Value
		}
		result.Cookies = append(result.Cookies, Cookie{
			Host:   s.baseHost,
			Scheme: "https",
			Name:   cookie.Name,
			Value:  cookie.Value,
		})
	}
	if result.SID == "" {
		return LoginResult{}, ErrSessionInvalid
	}
	return result, nil
}
