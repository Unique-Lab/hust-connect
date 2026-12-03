// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
)

func (s *Session) bindAuthDevice() (authStep, error) {
	req, err := s.controlRequest(s.ctx, http.MethodPost, "/passport/v1/auth/bindAuthDevice", nil, []byte(`{"reason":"","unbindList":"[]"}`))
	if err != nil {
		return authStep{}, err
	}
	body, err := s.controlBody(req, "")
	if err != nil {
		return authStep{}, err
	}
	var result struct {
		Code int `json:"code"`
		Data struct {
			authStepData
			BindStatus int `json:"bindStatus"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return authStep{}, err
	}
	if result.Code != 0 {
		return authStep{}, fmt.Errorf("bindAuthDevice failed with code %d", result.Code)
	}
	if result.Data.BindStatus == 1 {
		return authStep{}, fmt.Errorf("aTrust device limit reached; unbind a trusted device before connecting")
	}
	return authStepFromData(result.Data.authStepData), nil
}
