// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"bytes"
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

func (s *Session) ServerVersionInfo() ([]byte, error) {
	log.Infof("auth", "Perform GET /public/manifest")

	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, s.baseURL+"/public/manifest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aTrust server manifest returned HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if _, err := ParseServerVersionInfo(body); err != nil {
		return nil, err
	}
	return body, nil
}

type authConfigMode uint8

const (
	authDiscovery authConfigMode = iota
	authAfterOAuth
	authRefresh
)

func (s *Session) authConfig(ctx context.Context, mode authConfigMode) (int, []AuthInfo, error) {
	params := sharedParams()
	switch mode {
	case authDiscovery:
		params.Set("needTicket", "1")
	case authAfterOAuth:
		params.Set("mod", "1")
	case authRefresh:
		params.Set("needTicket", "0")
	}

	req, err := s.controlRequest(ctx, http.MethodGet, "/passport/v1/public/authConfig", params, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("x-sdp-rid", s.rid)
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := sessionResponseBody("authConfig", resp)
	if err != nil {
		return 0, nil, err
	}

	var re struct {
		Code *int `json:"code"`
		Data struct {
			AuthServerInfoList []AuthInfo `json:"authServerInfoList"`
			IsLogin            *int       `json:"isLogin"`
			CSRF               string     `json:"csrfToken"`
			Security           struct {
				CSRF string `json:"csrfToken"`
			} `json:"security"`
			AntiMITM antiMITMAttackData `json:"antiMITMAttackData"`
		} `json:"data"`
	}
	err = json.Unmarshal(body, &re)
	if err != nil {
		return 0, nil, err
	}
	if re.Code != nil {
		if err := sessionResponseCode("authConfig", *re.Code); err != nil {
			return 0, nil, err
		}
	}
	if mode == authRefresh && (re.Code == nil || re.Data.IsLogin == nil) {
		return 0, nil, fmt.Errorf("authConfig response missing code or isLogin")
	}
	if re.Data.IsLogin != nil && *re.Data.IsLogin != 0 && *re.Data.IsLogin != 1 {
		return 0, nil, fmt.Errorf("authConfig returned invalid login state")
	}
	if mode == authRefresh && *re.Data.IsLogin == 0 {
		return 0, nil, ErrSessionInvalid
	}
	responseCSRFToken := cmp.Or(re.Data.CSRF, re.Data.Security.CSRF)
	if len(re.Data.AntiMITM.raw) != 0 {
		if err := s.checkAntiMITMAuthConfig(ctx, resp, re.Data.AntiMITM, responseCSRFToken); err != nil {
			// Official desktop and Android clients report this through their
			// event/UI layer, but their authentication callers continue.
			log.Warnf("auth", "aTrust anti-MITM check failed. Verify the gateway with your administrator.")
			if s.OnGatewayCheckFailure != nil {
				s.OnGatewayCheckFailure()
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}

	s.csrfToken = responseCSRFToken
	s.signKey = sangforSignatureKey(re.Data.AntiMITM)

	isLogin := -1 // Missing is distinct from an explicit logged-out state.
	if re.Data.IsLogin != nil {
		isLogin = *re.Data.IsLogin
	}
	return isLogin, re.Data.AuthServerInfoList, nil
}

func (s *Session) checkAntiMITMAuthConfig(ctx context.Context, resp *http.Response, data antiMITMAttackData, csrfToken string) error {
	if err := verifySangforChallenge(data); err != nil {
		return err
	}
	if err := verifySangforMITMSignature(data); err != nil {
		return err
	}
	if data.Enable != 1 {
		return nil
	}
	if resp.TLS == nil {
		return fmt.Errorf("aTrust anti-MITM verification failed: response was not received over TLS")
	}
	if err := verifySangforCertificateIdentity(resp.TLS.PeerCertificates, data); err != nil {
		return err
	}
	if data.AntiMITMRequest {
		return nil
	}
	return s.performAntiMITMRequestContext(ctx, data, csrfToken)
}

func (s *Session) performAntiMITMRequestContext(ctx context.Context, data antiMITMAttackData, csrfToken string) error {
	nonce := sangforNonce()
	payload := []byte(fmt.Sprintf("\n            {\n                \"nonce\": \"%s\",\n                \"ticket\": \"%s\"\n            }\n        ", nonce, data.Ticket))

	params := sharedParams()
	if s.deviceID != "" {
		params.Set("mobileId", s.deviceID)
	}
	req, err := s.controlRequest(ctx, http.MethodPost, "/controller/v1/public/antiMITMRequest", params, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-csrf-token", csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("aTrust anti-MITM request failed with HTTP status %d", resp.StatusCode)
	}

	var result struct {
		Code int `json:"code"`
		Data struct {
			Nonce string `json:"nonce"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: invalid response: %w", err)
	}
	if result.Data.Nonce != nonce {
		return fmt.Errorf("aTrust anti-MITM request nonce mismatch")
	}
	if result.Code == 10000004 {
		return fmt.Errorf("aTrust anti-MITM request denied: session not found")
	}
	if result.Code == 10000008 {
		return fmt.Errorf("aTrust anti-MITM request detected a MITM attack")
	}

	expected := Signature(sangforSignatureKey(data), body)
	actual := strings.ToUpper(resp.Header.Get("X-Response-Sig"))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return fmt.Errorf("aTrust anti-MITM response signature mismatch")
	}
	return nil
}

func (s *Session) reportEnv() error {
	if s.ticket == "" {
		return fmt.Errorf("ticket is empty")
	}

	payload := map[string]interface{}{
		"ticket":   s.ticket,
		"deviceId": s.deviceID,
		"env": map[string]interface{}{
			"endpoint": map[string]interface{}{
				"device_id": s.deviceID,
				"device": map[string]interface{}{
					"type": "browser",
				},
				"mac_addresses": s.macAddresses,
			},
		},
	}
	body, _ := json.Marshal(payload)
	req, err := s.controlRequest(s.ctx, http.MethodPost, "/controller/v1/public/reportEnv", nil, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-Request-Sig", Signature(s.signKey, append([]byte(req.URL.RequestURI()), body...)))
	return s.loginResponse(req, "reportEnv", nil)
}

type authServiceInfo struct {
	AuthID   string `json:"authId"`
	AuthType string `json:"authType"`
}

type authStepData struct {
	BindStatus      int               `json:"bindStatus"`
	NextService     string            `json:"nextService"`
	NextServiceList []authServiceInfo `json:"nextServiceList"`
}

type authStep struct {
	Service string
	AuthID  string
}

func authStepFromData(data authStepData) authStep {
	step := authStep{Service: data.NextService}
	if len(data.NextServiceList) == 0 {
		return step
	}
	selected := data.NextServiceList[0]
	for _, service := range data.NextServiceList {
		if step.Service != "" && service.AuthType == step.Service {
			selected = service
			break
		}
	}
	step.Service = cmp.Or(step.Service, selected.AuthType)
	step.AuthID = selected.AuthID
	// An untyped step with an ID is still a gateway challenge.
	if step.Service == "" && step.AuthID != "" {
		step.Service = "unknown"
	}

	return step
}

func (s *Session) controlRequest(ctx context.Context, method, path string, params url.Values, body []byte) (*http.Request, error) {
	if params == nil {
		params = sharedParams()
	}
	req, err := http.NewRequestWithContext(ctx, method, s.baseURL+path+"?"+params.Encode(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	log.Infof("auth", "Perform %s %s", method, path)
	s.setControlHeaders(req)
	if body != nil {
		req.Header.Set("Content-Type", "application/json;charset=utf-8")
	}
	return req, nil
}

func (s *Session) setControlHeaders(req *http.Request) {
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", traceID())
}

func (s *Session) controlBody(req *http.Request, sessionOperation string) ([]byte, error) {
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if sessionOperation != "" {
		return sessionResponseBody(sessionOperation, resp)
	}
	return io.ReadAll(resp.Body)
}

// Login steps do not trigger saved-session recovery on business errors.
func (s *Session) loginResponse(req *http.Request, operation string, next *authStepData) error {
	body, err := s.controlBody(req, "")
	if err != nil {
		return err
	}
	var result struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return err
	}
	if result.Code != 0 {
		return fmt.Errorf("%s failed with code %d", operation, result.Code)
	}
	if next != nil && len(result.Data) > 0 {
		return json.Unmarshal(result.Data, next)
	}
	return nil
}

func (s *Session) requestStep(step authStep) (authStep, error) {
	params := sharedParams()
	method := http.MethodGet
	var payload []byte
	enhanced := false
	switch step.Service {
	case "auth/authCheck", "auth/accessCheck":
	case "auth/preEnhancedAuth", "auth/enhancedConfirm", "auth/enhancedDone":
		enhanced = true
		if step.AuthID != "" {
			params.Set("authId", step.AuthID)
		}
	case "auth/bindAuthDevice":
		method = http.MethodPost
		payload = []byte(`{"reason":"","unbindList":"[]"}`)
	default:
		return authStep{}, fmt.Errorf("unsupported next authentication service: %s", step.Service)
	}
	req, err := s.controlRequest(s.ctx, method, "/passport/v1/"+step.Service, params, payload)
	if err != nil {
		return authStep{}, err
	}
	if enhanced {
		req.Header.Set("x-sdp-env", s.env)
	}
	var data authStepData
	if err := s.loginResponse(req, step.Service, &data); err != nil {
		return authStep{}, err
	}
	if step.Service == "auth/bindAuthDevice" && data.BindStatus == 1 {
		return authStep{}, fmt.Errorf("aTrust device limit reached; unbind a trusted device before connecting")
	}
	return authStepFromData(data), nil
}

// User endpoints require an explicit success code and a data object.
// Keep the raw envelope for the policy decoder without copying the app list.
func userResponse[T any](s *Session, req *http.Request, operation string, data *T) ([]byte, error) {
	body, err := s.controlBody(req, operation)
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Code *int `json:"code"`
		Data *T   `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, err
	}
	if envelope.Code == nil {
		return nil, fmt.Errorf("%s response missing code", operation)
	}
	if err := sessionResponseCode(operation, *envelope.Code); err != nil {
		return nil, err
	}
	if envelope.Data == nil {
		return nil, fmt.Errorf("%s response missing data", operation)
	}
	*data = *envelope.Data
	return body, nil
}

func (s *Session) onlineInfo() (string, error) {
	req, err := s.controlRequest(s.ctx, http.MethodGet, "/passport/v1/user/onlineInfo", nil, nil)
	if err != nil {
		return "", err
	}
	var data struct {
		Username string `json:"username"`
	}
	if _, err := userResponse(s, req, "onlineInfo", &data); err != nil {
		return "", err
	}
	if data.Username == "" {
		return "", fmt.Errorf("onlineInfo response missing username")
	}
	return data.Username, nil
}

func (s *Session) ClientResource() ([]byte, error) {
	const request = `{"resourceType":{"appList":{},"favoriteAppList":{},"featureCenter":{},"sdpPolicy":{},"uemSpace":{"params":{"action":"login"}}}}`
	req, err := s.controlRequest(s.ctx, http.MethodPost, "/controller/v1/user/clientResource", nil, []byte(request))
	if err != nil {
		return nil, err
	}
	return userResponse(s, req, "clientResource", &struct{}{})
}

func sessionResponseBody(operation string, resp *http.Response) ([]byte, error) {
	switch resp.StatusCode {
	case http.StatusOK:
		return io.ReadAll(resp.Body)
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, fmt.Errorf("%s HTTP %d: %w", operation, resp.StatusCode, ErrSessionInvalid)
	default:
		return nil, fmt.Errorf("%s HTTP %d", operation, resp.StatusCode)
	}
}

func sessionResponseCode(operation string, code int) error {
	switch {
	case code == 0:
		return nil
	case IsSessionInvalidCode(int64(code)):
		return fmt.Errorf("%s code %d: %w", operation, code, ErrSessionInvalid)
	default:
		return fmt.Errorf("%s failed with code %d", operation, code)
	}
}

func parsePortalTicketFromRedirect(redirectLocation, baseHost string) (string, error) {
	redirectURL, err := url.Parse(redirectLocation)
	if err != nil {
		return "", err
	}
	if redirectURL.Scheme != "https" {
		return "", fmt.Errorf("invalid redirect url: scheme not https")
	}
	if redirectURL.Host != baseHost {
		return "", fmt.Errorf("invalid redirect url: host not match")
	}
	if redirectURL.Path != "/portal/shortcut.html" {
		return "", fmt.Errorf("invalid redirect url: path not match")
	}
	queries := redirectURL.Query()
	if queries.Get("data") == "" {
		return "", fmt.Errorf("invalid redirect url: data not found")
	}

	var tk struct {
		Ticket string `json:"ticket"`
	}
	if err := json.Unmarshal([]byte(queries.Get("data")), &tk); err != nil {
		return "", err
	}
	if tk.Ticket == "" {
		return "", fmt.Errorf("invalid portal data: ticket not found")
	}
	return tk.Ticket, nil
}
