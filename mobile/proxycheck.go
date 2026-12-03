// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

const (
	campusHTTPHost  = "gcxl.hust.edu.cn"
	campusHTTPSHost = "crs.hust.edu.cn"
	publicHost      = "www.baidu.com"
)

type routeEvidence struct{ dns, route string }

func CampusURL() string { return "https://" + campusHTTPSHost + "/" }

func (c *Client) recordRoute(host, stage, choice string) {
	if host != campusHTTPHost && host != campusHTTPSHost && host != publicHost {
		return
	}
	c.traceMu.Lock()
	defer c.traceMu.Unlock()
	if c.trace == nil {
		return
	}
	evidence := c.trace[host]
	if stage == "dns" {
		evidence.dns = choice
	} else if stage == "route" {
		evidence.route = choice
	}
	c.trace[host] = evidence
}

// CheckProxies checks the current device's loopback endpoints with three
// bounded requests. It keeps only route decisions for the two fixed hosts.
func (c *Client) CheckProxies(userAgent string) string {
	c.probeMu.Lock()
	defer c.probeMu.Unlock()
	httpAddress, socksAddress := c.HTTPAddress(), c.SOCKSAddress()
	if httpAddress == "" || socksAddress == "" {
		return "Connect before checking the local proxies."
	}
	c.traceMu.Lock()
	c.trace = make(map[string]routeEvidence)
	c.traceMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	httpProxy := &url.URL{Scheme: "http", Host: httpAddress}
	socksProxy := &url.URL{Scheme: "socks5h", Host: socksAddress}
	campusHTTP := make(chan string, 1)
	publicHTTPS := make(chan string, 1)
	campusSOCKS := make(chan string, 1)
	go func() { campusHTTP <- probe(ctx, httpProxy, "http://"+campusHTTPHost+"/", userAgent) }()
	go func() { publicHTTPS <- probe(ctx, httpProxy, "https://"+publicHost+"/", userAgent) }()
	go func() { campusSOCKS <- probe(ctx, socksProxy, CampusURL(), userAgent) }()

	httpResult, httpsResult, socksResult := <-campusHTTP, <-publicHTTPS, <-campusSOCKS
	c.traceMu.Lock()
	campusHTTPRoute, campusHTTPSRoute, public := c.trace[campusHTTPHost], c.trace[campusHTTPSHost], c.trace[publicHost]
	c.trace = nil
	c.traceMu.Unlock()

	return fmt.Sprintf("GCXL HTTP: %s\n%s\n\nCRS HTTPS via SOCKS5: %s\n%s\n\nBaidu HTTPS CONNECT: %s\n%s",
		httpResult, campusHTTPRoute, socksResult, campusHTTPSRoute, httpsResult, public)
}

func (e routeEvidence) String() string {
	if e.dns == "" {
		e.dns = "unobserved"
	}
	if e.route == "" {
		e.route = "no successful dial"
	}
	return e.dns + " / " + e.route
}

func probe(ctx context.Context, proxy *url.URL, target, userAgent string) string {
	transport := &http.Transport{Proxy: http.ProxyURL(proxy)}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "invalid test address"
	}
	request.Header.Set("User-Agent", userAgent)
	response, err := client.Do(request)
	if err != nil {
		return "request failed"
	}
	_ = response.Body.Close()
	return fmt.Sprintf("HTTP %d", response.StatusCode)
}
