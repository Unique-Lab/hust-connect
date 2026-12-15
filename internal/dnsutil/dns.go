// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package dnsutil

import (
	"errors"
	"net"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// A trailing dot marks an absolute name; two or more are malformed.
func NormalizeHostname(host string) string {
	host = strings.TrimSpace(host)
	if strings.HasSuffix(host, "..") {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// DNSNegative preserves the wire result lost by net.DNSError.IsNotFound.
type DNSNegative struct {
	Code dnsmessage.RCode
	Err  error
}

func (e *DNSNegative) Error() string { return e.Err.Error() }
func (e *DNSNegative) Unwrap() error { return e.Err }

// LookupRCode returns a negative answer when every attempted transport and server
// agrees. A timeout, authorization failure or conflicting reply is inconclusive.
func LookupRCode(err error) dnsmessage.RCode {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		errs := joined.Unwrap()
		if len(errs) == 0 {
			return dnsmessage.RCodeServerFailure
		}
		code := LookupRCode(errs[0])
		for _, child := range errs[1:] {
			if LookupRCode(child) != code {
				return dnsmessage.RCodeServerFailure
			}
		}
		return code
	}
	if negative, ok := err.(*DNSNegative); ok {
		return negative.Code
	}
	if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary {
		return dnsmessage.RCodeNameError
	}
	if cause := errors.Unwrap(err); cause != nil {
		return LookupRCode(cause)
	}
	return dnsmessage.RCodeServerFailure
}

// IsNegativeAnswer reports a conclusive NXDOMAIN or NODATA response across
// every attempted server and transport.
func IsNegativeAnswer(err error) bool {
	code := LookupRCode(err)
	return code == dnsmessage.RCodeNameError || code == dnsmessage.RCodeSuccess
}
