// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package dnsutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestLookupRCode(t *testing.T) {
	missing := &DNSNegative{Code: dnsmessage.RCodeNameError, Err: &net.DNSError{IsNotFound: true}}
	for _, tc := range []struct {
		name string
		err  error
		want dnsmessage.RCode
	}{
		{"agreed", errors.Join(missing, missing), dnsmessage.RCodeNameError},
		{"timeout", context.DeadlineExceeded, dnsmessage.RCodeServerFailure},
		{"timeout and negative", errors.Join(missing, context.DeadlineExceeded), dnsmessage.RCodeServerFailure},
		{"unauthorized and negative", errors.Join(errors.New("not authorized"), missing), dnsmessage.RCodeServerFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := LookupRCode(fmt.Errorf("resolve via campus DNS: %w", tc.err)); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
