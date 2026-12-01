// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
	"github.com/HIkaede/hust-connect/internal/core/client"
	"github.com/HIkaede/hust-connect/internal/core/log"
)

const (
	UserAgent    = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) aTrustTray/2.4.10.50 Chrome/83.0.4103.94 Electron/9.0.2 Safari/537.36 aTrustTray-Linux-Plat-Ubuntu-x64 SPCClientType"
	maxAuthSteps = 8
)

var sharedParams = url.Values{
	"clientType": {"SDPClient"},
	"platform":   {"Linux"},
	"lang":       {"en-US"},
}

func WithSharedParams(extra url.Values) url.Values {
	combined := make(url.Values, len(sharedParams)+len(extra))
	for k, v := range sharedParams {
		combined[k] = append([]string(nil), v...)
	}

	for k, v := range extra {
		for _, val := range v {
			// notice: not Add()
			combined.Set(k, val)
		}
	}

	return combined
}

type Cookie struct {
	Host   string `json:"host"`
	Scheme string `json:"scheme"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

type ClientAuthData struct {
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
	totpSecret   string

	baseHost string
	baseURL  string

	rid            string
	env            string
	csrfToken      string
	pubKey         string
	pubKeyExp      string
	antiReplayRand string
	ticket         string
	nextService    string

	response         map[string]json.RawMessage
	challengeHandler authchallenge.Handler
}

func NewSession(server string, tlsKeyLogWriter io.Writer, dialContext ...client.DialContextFunc) *Session {
	return NewSessionContext(context.Background(), server, tlsKeyLogWriter, dialContext...)
}

func NewSessionContext(ctx context.Context, server string, tlsKeyLogWriter io.Writer, dialContext ...client.DialContextFunc) *Session {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			KeyLogWriter:       tlsKeyLogWriter,
		},
	}
	if len(dialContext) > 0 && dialContext[0] != nil {
		tr.DialContext = dialContext[0]
	}
	jar, _ := cookiejar.New(nil)
	httpClient := &http.Client{Transport: tr, Jar: jar, Timeout: 20 * time.Second}

	return &Session{
		ctx:      ctx,
		client:   httpClient,
		baseHost: server,
		baseURL:  "https://" + server,
		rid:      base64.StdEncoding.EncodeToString([]byte(server)),
		response: make(map[string]json.RawMessage),
	}
}

func (s *Session) request(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(s.ctx, cancel)

	resp, err := s.client.Do(req.WithContext(ctx))
	if err != nil {
		stop()
		cancel()
		return nil, err
	}

	resp.Body = &releaseOnClose{ReadCloser: resp.Body, release: func() { stop(); cancel() }}
	return resp, nil
}

type releaseOnClose struct {
	io.ReadCloser
	release func()
}

func (b *releaseOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}

type AuthInfo struct {
	LoginDomain string `json:"loginDomain"`
	AuthID      string `json:"authId"`
	AuthType    string `json:"authType"`
	AuthName    string `json:"authName"`
	SubType     string `json:"subType"`
	LoginURL    string `json:"loginUrl"`
}

type LoginOptions struct {
	DeviceID         string
	MACAddresses     []string
	Cookies          []Cookie
	TOTPSecret       string
	ChallengeHandler authchallenge.Handler
}

type LoginResult struct {
	Resumed  bool
	Username string
	SID      string
	Cookies  []Cookie
}

type LoginMethod interface {
	AuthType() string
	selectAuthInfo([]AuthInfo) (AuthInfo, error)
	login(*Session, AuthInfo) error
}

func (s *Session) randSdpId(n ...int) string {
	length := 8
	if len(n) > 0 {
		length = n[0]
	}
	hexes := make([]byte, length)
	for i := 0; i < length; i++ {
		hexes[i] = "0123456789abcdef"[mathrand.Intn(16)]
	}
	return string(hexes)
}

func (s *Session) GetAuthInfoList() ([]AuthInfo, error) {
	_, list, err := s.authConfig(false, true)
	return list, err
}

func (s *Session) continueAuth(step authStep) error {
	for attempt := 0; attempt < maxAuthSteps; attempt++ {
		log.DebugPrintf("Continue authentication: service=%s smsMode=%d", step.Service, step.SMSMode)

		var err error
		switch step.Service {
		case "":
			return nil
		case "auth/authCheck":
			step, err = s.authCheck()
		case "auth/sms":
			step, err = s.completeSMS(step)
		case "auth/customSms":
			step, err = s.completeCustomSMS()
		case "auth/totp":
			step, err = s.completeTOTP()
		case "auth/radius":
			step, err = s.completeRadius("auth/token")
		case "auth/challenge":
			step, err = s.completeRadius("auth/challenge")
		case "auth/accessCheck":
			step, err = s.accessCheck()
		case "auth/preEnhancedAuth", "auth/enhancedConfirm", "auth/enhancedDone":
			step, err = s.completeEnhancedAuth(step)
		case "auth/bindAuthDevice":
			step, err = s.bindAuthDevice()
		case "auth/token":
			return fmt.Errorf("token authentication type is missing")
		default:
			return fmt.Errorf("unsupported next authentication service: %s", step.Service)
		}
		if err != nil {
			return err
		}
	}

	return fmt.Errorf("authentication chain exceeded %d steps", maxAuthSteps)
}

func (s *Session) completeSMS(step authStep) (authStep, error) {
	switch step.SMSMode {
	case smsWithAuthID:
		// HITSZ-style gateways refresh the ticket-bearing auth config before
		// querying the phone number and sending the SMS.
		if _, _, err := s.authConfig(true, true); err != nil {
			return authStep{}, err
		}
	case smsWithoutAuthID:
		// SARI-style gateways refresh auth config after sending the SMS.
	default:
		return authStep{}, fmt.Errorf("unknown SMS authentication mode")
	}

	if _, err := s.phoneNumber(step.AuthID); err != nil {
		log.Println("Could not obtain aTrust phone number")
	}

	if err := s.authSms(step); err != nil {
		return authStep{}, err
	}

	if step.SMSMode == smsWithoutAuthID {
		if _, _, err := s.authConfig(true, true); err != nil {
			return authStep{}, err
		}
	}

	return s.smsCheckCode(step)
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
	s.totpSecret = opts.TOTPSecret
	s.challengeHandler = opts.ChallengeHandler
	if s.challengeHandler == nil {
		s.challengeHandler = authchallenge.UnsupportedHandler{}
	}
	s.env = base64.StdEncoding.EncodeToString([]byte(`{"deviceId":"` + opts.DeviceID + `"}`))

	isLogin, authInfoList, err := s.authConfig(false, true)
	if errors.Is(err, ErrSessionInvalid) && len(opts.Cookies) > 0 && method != nil {
		log.Println("Saved aTrust session expired; starting a new login")
		s.client.Jar, _ = cookiejar.New(nil)
		isLogin, authInfoList, err = s.authConfig(false, true)
	}
	if err != nil {
		return LoginResult{}, err
	}
	if isLogin == 1 {
		log.Println("Already logged in")
		username, err := s.onlineInfo()
		if err != nil {
			return LoginResult{}, err
		}
		sid, cookies := sessionCookies(s)
		return LoginResult{
			Username: username,
			Resumed:  true,
			SID:      sid,
			Cookies:  cookies,
		}, nil
	}

	if method == nil {
		return LoginResult{}, fmt.Errorf("login method is nil, but user is not logged in")
	}
	authInfo, err := method.selectAuthInfo(authInfoList)
	if err != nil {
		return LoginResult{}, err
	}
	log.Printf("Starting login with auth type: %s, login domain: %q", method.AuthType(), authInfo.LoginDomain)
	err = method.login(s, authInfo)
	if err != nil {
		return LoginResult{}, err
	}

	err = s.reportEnv()
	if err != nil {
		return LoginResult{}, err
	}

	nextService := s.nextService
	if nextService == "" {
		nextService = "auth/authCheck"
	}
	err = s.continueAuth(authStep{Service: nextService})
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
