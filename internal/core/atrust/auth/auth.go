// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"context"
	"crypto/tls"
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

	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
	"log"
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
	ctx          context.Context
	client       *http.Client
	deviceID     string
	macAddresses []string
	signKey      []byte
	username     string

	baseHost string
	baseURL  string

	rid       string
	env       string
	csrfToken string
	ticket    string

	challengeHandler authchallenge.Handler
}

func NewSessionContext(ctx context.Context, server string, roots *x509.CertPool, dial func(context.Context, string, string) (net.Conn, error)) *Session {
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: dial}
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

// LoginMethod selects the domain for the HUST OAuth2 login.
type LoginMethod func([]AuthInfo) (string, error)

func traceID() string {
	var hexes [8]byte
	for i := range hexes {
		hexes[i] = "0123456789abcdef"[mathrand.Intn(16)]
	}
	return string(hexes[:])
}

func (s *Session) continueAuth(step authStep) error {
	for attempt := 0; attempt < maxAuthSteps; attempt++ {

		var err error
		switch step.Service {
		case "":
			return nil
		case "auth/authCheck", "auth/accessCheck":
			step, err = s.requestStep(step, false)
		case "auth/preEnhancedAuth", "auth/enhancedConfirm", "auth/enhancedDone":
			step, err = s.requestStep(step, true)
		case "auth/bindAuthDevice":
			step, err = s.bindAuthDevice()
		default:
			return fmt.Errorf("unsupported next authentication service: %s", step.Service)
		}
		if err != nil {
			return err
		}
	}

	return fmt.Errorf("authentication chain exceeded %d steps", maxAuthSteps)
}

func (s *Session) Login(method LoginMethod, opts LoginOptions) (LoginResult, error) {
	if len(opts.Cookies) > 0 {
		for _, cookie := range opts.Cookies {
			c := &http.Cookie{
				Name:  cookie.Name,
				Value: cookie.Value,
			}
			s.client.Jar.SetCookies(&url.URL{Host: cookie.Host, Scheme: cookie.Scheme}, []*http.Cookie{c})
		}
	}

	s.deviceID = opts.DeviceID
	s.macAddresses = opts.MACAddresses
	s.challengeHandler = opts.ChallengeHandler
	if s.challengeHandler == nil {
		s.challengeHandler = authchallenge.UnsupportedHandler{}
	}
	s.env = base64.StdEncoding.EncodeToString([]byte(`{"deviceId":"` + opts.DeviceID + `"}`))

	resuming := len(opts.Cookies) > 0
	result, authInfoList, err := s.loginState(resuming)
	if errors.Is(err, ErrSessionInvalid) && resuming && method != nil {
		log.Println("Saved aTrust session expired; starting a new login")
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
	authInfo, err := selectOAuth2Info(authInfoList, method)
	if err != nil {
		return LoginResult{}, err
	}
	log.Printf("Starting aTrust OAuth2 login in domain %q", authInfo.LoginDomain)
	err = s.loginOAuth2(authInfo)
	if err != nil {
		return LoginResult{}, err
	}

	err = s.reportEnv()
	if err != nil {
		return LoginResult{}, err
	}

	err = s.continueAuth(authStep{Service: "auth/authCheck"})
	if err != nil {
		return LoginResult{}, err
	}

	username, err := s.onlineInfo()
	if err != nil {
		return LoginResult{}, err
	}

	sid, cookies := sessionCookies(s)
	return LoginResult{
		Username: username,
		SID:      sid,
		Cookies:  cookies,
	}, nil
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
	username, err := s.onlineInfo()
	if err != nil {
		return nil, nil, err
	}
	result, err := s.Snapshot()
	if err != nil {
		return nil, nil, err
	}
	result.Username, result.Resumed = username, resuming
	return &result, nil, nil
}

func sessionCookies(s *Session) (string, []Cookie) {
	cookies := make([]Cookie, 0)
	sid := ""
	for _, cookie := range s.client.Jar.Cookies(&url.URL{Host: s.baseHost, Scheme: "https"}) {
		if cookie.Name == "sid" {
			sid = cookie.Value
		}
		cookies = append(cookies, Cookie{
			Host:   s.baseHost,
			Scheme: "https",
			Name:   cookie.Name,
			Value:  cookie.Value,
		})
	}
	return sid, cookies
}
