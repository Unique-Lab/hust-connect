//go:build cgo

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security -framework SystemConfiguration
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Authorization.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

static CFStringRef copyPrimaryService(CFStringRef family) {
	CFStringRef key = SCDynamicStoreKeyCreateNetworkGlobalEntity(NULL, kSCDynamicStoreDomainState, family);
	if (key == NULL) return NULL;
	CFTypeRef state = SCDynamicStoreCopyValue(NULL, key);
	CFRelease(key);
	if (state == NULL) return NULL;
	CFTypeRef id = CFGetTypeID(state) == CFDictionaryGetTypeID()
		? CFDictionaryGetValue(state, kSCDynamicStorePropNetPrimaryService) : NULL;
	if (id != NULL && CFGetTypeID(id) == CFStringGetTypeID()) CFRetain(id);
	else id = NULL;
	CFRelease(state);
	return id;
}

static CFStringRef copyService(void) {
	CFStringRef ipv4 = copyPrimaryService(kSCEntNetIPv4);
	CFStringRef ipv6 = copyPrimaryService(kSCEntNetIPv6);
	if (ipv4 == NULL) return ipv6;
	if (ipv6 == NULL) return ipv4;
	Boolean same = CFEqual(ipv4, ipv6);
	CFRelease(ipv6);
	if (same) return ipv4;
	CFRelease(ipv4);
	return NULL;
}

static SCPreferencesRef proxyPreferences(Boolean writable, AuthorizationRef *auth) {
	if (!writable || geteuid() == 0)
		return SCPreferencesCreate(NULL, CFSTR("hust-connect"), NULL);
	if (AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, auth) != errAuthorizationSuccess)
		return NULL;
	return SCPreferencesCreateWithAuthorization(NULL, CFSTR("hust-connect"), NULL, *auth);
}

static CFDictionaryRef proxyConfiguration(SCPreferencesRef prefs, CFStringRef id, SCNetworkProtocolRef *protocol) {
	SCNetworkServiceRef service = SCNetworkServiceCopy(prefs, id);
	if (service == NULL) return NULL;
	*protocol = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies);
	CFRelease(service);
	if (*protocol == NULL || !SCNetworkProtocolGetEnabled(*protocol)) return NULL;
	return SCNetworkProtocolGetConfiguration(*protocol);
}

static char *copyString(CFTypeRef value, CFIndex *written) {
	if (CFGetTypeID(value) != CFStringGetTypeID()) return NULL;
	CFIndex length = CFStringGetLength(value);
	CFIndex maximum = CFStringGetMaximumSizeForEncoding(length, kCFStringEncodingUTF8);
	if (maximum < 0 || maximum > 65536) return NULL;
	char *text = malloc(maximum + 1);
	if (text != NULL && CFStringGetBytes(value, CFRangeMake(0, length),
		kCFStringEncodingUTF8, 0, false, (UInt8 *)text, maximum, written) == length)
		return text;
	free(text);
	return NULL;
}

static CFTypeRef getProxyValue(CFDictionaryRef dict, CFStringRef key) {
	return CFDictionaryGetValue(dict, key);
}

static Boolean getNumber(CFTypeRef value, int64_t *n) {
	return CFGetTypeID(value) == CFNumberGetTypeID() && !CFNumberIsFloatType(value)
		&& CFNumberGetValue(value, kCFNumberSInt64Type, n);
}

static Boolean isEmptyProxyAuthValue(CFTypeRef value) {
	if (value == NULL || value == kCFBooleanFalse) return true;
	int64_t number;
	return (CFGetTypeID(value) == CFStringGetTypeID() && CFStringGetLength(value) == 0)
		|| (getNumber(value, &number) && number == 0);
}

static void setString(CFMutableDictionaryRef dict, CFStringRef key, CFStringRef value) {
	if (value == NULL) CFDictionaryRemoveValue(dict, key);
	else CFDictionarySetValue(dict, key, value);
}

static Boolean setNumber(CFMutableDictionaryRef dict, CFStringRef key, int64_t n) {
	CFNumberRef num = CFNumberCreate(NULL, kCFNumberSInt64Type, &n);
	if (num == NULL) return false;
	CFDictionarySetValue(dict, key, num);
	CFRelease(num);
	return true;
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unsafe"
)

const darwinKey = "macos-proxies"

type darwinProxy struct {
	primary func() (string, error)
	service string
	applied bool
}

var darwinProxyKeys = []string{
	"HTTPEnable", "HTTPProxy", "HTTPPort",
	"HTTPSEnable", "HTTPSProxy", "HTTPSPort",
	"SOCKSEnable", "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable",
}

func platformBackend() (backend, error) {
	// Recovery selects the saved service even when there is no primary.
	return &darwinProxy{}, nil
}

func (b *darwinProxy) selectService() error {
	service, err := darwinActiveService()
	if err != nil {
		return err
	}
	b.service = service
	// Recovery is complete. A new transaction needs no notification before its first commit.
	b.applied = true
	return nil
}

func darwinActiveService() (string, error) {
	id := C.copyService()
	if id == 0 {
		return "", fmt.Errorf("%w: macOS requires one primary network service", ErrUnavailable)
	}
	defer C.CFRelease(C.CFTypeRef(id))
	return darwinString(C.CFTypeRef(id))
}

const darwinBackendPrefix = "macos:"

func (b *darwinProxy) ID() string {
	if b.service == "" {
		return ""
	}
	return darwinBackendPrefix + b.service
}

func (*darwinProxy) recoveryBackend(id string) backend {
	service, ok := strings.CutPrefix(id, darwinBackendPrefix)
	if !ok || service == "" || strings.ContainsRune(service, 0) {
		return nil
	}
	return &darwinProxy{service: service}
}

func (b *darwinProxy) checkActiveService(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	primary := b.primary
	if primary == nil {
		primary = darwinActiveService
	}
	active, err := primary()
	if err != nil {
		return err
	}
	if active != b.service {
		return fmt.Errorf("%w: the macOS primary network service changed", ErrConflict)
	}
	return nil
}

func (*darwinProxy) Plan(host, port string) []change {
	fields := map[string]string{
		"HTTPEnable": "1", "HTTPProxy": host, "HTTPPort": port,
		"HTTPSEnable": "1", "HTTPSProxy": host, "HTTPSPort": port,
		"SOCKSEnable": "0", "ProxyAutoConfigEnable": "0", "ProxyAutoDiscoveryEnable": "0",
	}
	text, _ := json.Marshal(fields)
	return []change{set(darwinKey, string(text))}
}

func (b *darwinProxy) Read(ctx context.Context, key string) (snapshot value, err error) {
	if key != darwinKey {
		return value{}, errors.New("unknown macOS proxy setting")
	}
	err = b.preferences(ctx, false, func(_ C.SCPreferencesRef, _ C.SCNetworkProtocolRef, dict C.CFDictionaryRef) error {
		snapshot, err = darwinSnapshot(dict)
		return err
	})
	return snapshot, err
}

func (b *darwinProxy) Write(ctx context.Context, entry change, installing bool) error {
	key, next := entry.Key, entry.After
	var fields map[string]string
	if key != darwinKey || !next.Present || json.Unmarshal([]byte(next.Text), &fields) != nil || fields == nil {
		return errors.New("invalid macOS proxy settings")
	}
	for key := range fields {
		if !slices.Contains(darwinProxyKeys, key) {
			return errors.New("unknown macOS proxy setting")
		}
	}

	return b.preferences(ctx, true, func(prefs C.SCPreferencesRef, protocol C.SCNetworkProtocolRef, dict C.CFDictionaryRef) error {
		if installing {
			if err := b.checkActiveService(ctx); err != nil {
				return err
			}
		}
		current, err := darwinSnapshot(dict)
		if err != nil {
			return err
		}
		if current != entry.Before {
			return ErrConflict
		}
		updated := C.CFDictionaryCreateMutableCopy(0, 0, dict)
		if updated == 0 {
			return errors.New("copy macOS proxy settings")
		}
		defer C.CFRelease(C.CFTypeRef(updated))
		for _, key := range darwinProxyKeys {
			name := darwinCFString(key)
			text, exists := fields[key]
			err := darwinSet(updated, name, key, text, exists)
			C.CFRelease(C.CFTypeRef(name))
			if err != nil {
				return err
			}
		}
		if C.SCNetworkProtocolSetConfiguration(protocol, C.CFDictionaryRef(updated)) == 0 {
			return darwinSCError("store proxy configuration")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if C.SCPreferencesCommitChanges(prefs) == 0 {
			return darwinSCError("commit proxy configuration")
		}
		b.applied = false
		return b.apply(prefs)
	})
}

func (b *darwinProxy) Notify(ctx context.Context) error {
	if b.applied {
		return ctx.Err()
	}
	// A crash can leave the persistent settings committed before they were applied.
	return b.preferences(ctx, true, func(prefs C.SCPreferencesRef, _ C.SCNetworkProtocolRef, _ C.CFDictionaryRef) error {
		return b.apply(prefs)
	})
}

func (b *darwinProxy) apply(prefs C.SCPreferencesRef) error {
	if C.SCPreferencesApplyChanges(prefs) == 0 {
		return darwinSCError("apply proxy configuration")
	}
	b.applied = true
	return nil
}

func (b *darwinProxy) preferences(ctx context.Context, writable bool, use func(C.SCPreferencesRef, C.SCNetworkProtocolRef, C.CFDictionaryRef) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// SCError refers to the last SystemConfiguration call on the current thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var auth C.AuthorizationRef
	var writeFlag C.Boolean
	if writable {
		writeFlag = 1
	}
	prefs := C.proxyPreferences(writeFlag, &auth)
	if auth != nil {
		defer C.AuthorizationFree(auth, 0)
	}
	if prefs == 0 {
		if writable && auth == nil && os.Geteuid() != 0 {
			return fmt.Errorf("%w: could not obtain macOS network settings authorization", ErrUnavailable)
		}
		return darwinSCError("open network preferences")
	}
	defer C.CFRelease(C.CFTypeRef(prefs))

	if writable {
		if C.SCPreferencesLock(prefs, 0) == 0 {
			return darwinSCError("lock network preferences")
		}
		defer C.SCPreferencesUnlock(prefs)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	service := darwinCFString(b.service)
	defer C.CFRelease(C.CFTypeRef(service))
	var protocol C.SCNetworkProtocolRef
	dict := C.proxyConfiguration(prefs, service, &protocol)
	if protocol != 0 {
		defer C.CFRelease(C.CFTypeRef(protocol))
	}
	if dict == 0 {
		return fmt.Errorf("%w: macOS network service %q is missing or has no enabled proxy configuration", ErrUnavailable, b.service)
	}
	return use(prefs, protocol, dict)
}

func darwinSnapshot(dict C.CFDictionaryRef) (value, error) {
	// Avoid reusing an authenticated proxy's settings with the local listener.
	for _, key := range []string{
		"HTTPProxyUsername", "HTTPProxyPassword", "HTTPUser", "HTTPRequiresPassword", "HTTPProxyAuthenticated",
		"HTTPSProxyUsername", "HTTPSProxyPassword", "HTTPSUser", "HTTPSRequiresPassword", "HTTPSProxyAuthenticated",
	} {
		name := darwinCFString(key)
		configured := C.isEmptyProxyAuthValue(C.getProxyValue(dict, name)) == 0
		C.CFRelease(C.CFTypeRef(name))
		if configured {
			return value{}, errors.New("authenticated macOS proxies are unsupported")
		}
	}
	fields := make(map[string]string)
	for _, key := range darwinProxyKeys {
		name := darwinCFString(key)
		current := C.getProxyValue(dict, name)
		C.CFRelease(C.CFTypeRef(name))
		if current == 0 {
			continue
		}
		if darwinHostKey(key) {
			host, err := darwinString(current)
			if err != nil || !darwinValidHost(host) {
				return value{}, errors.New("unsupported macOS proxy host or authenticated proxy")
			}
			fields[key] = host
			continue
		}
		var n C.int64_t
		if C.getNumber(current, &n) == 0 {
			return value{}, errors.New("unsupported macOS numeric proxy setting")
		}
		fields[key] = strconv.FormatInt(int64(n), 10)
	}
	encoded, _ := json.Marshal(fields)
	return value{Present: true, Text: string(encoded)}, nil
}

func darwinSet(dict C.CFMutableDictionaryRef, name C.CFStringRef, key, text string, exists bool) error {
	if !exists {
		C.setString(dict, name, 0)
		return nil
	}
	if darwinHostKey(key) {
		if !darwinValidHost(text) {
			return errors.New("invalid macOS proxy host")
		}
		host := darwinCFString(text)
		if host == 0 {
			return errors.New("invalid macOS proxy host")
		}
		defer C.CFRelease(C.CFTypeRef(host))
		C.setString(dict, name, host)
		return nil
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return errors.New("invalid macOS proxy number")
	}
	if C.setNumber(dict, name, C.int64_t(n)) == 0 {
		return errors.New("create macOS proxy number")
	}
	return nil
}

func darwinHostKey(key string) bool { return key == "HTTPProxy" || key == "HTTPSProxy" }

func darwinValidHost(host string) bool {
	if len(host) > 65536 || strings.ContainsAny(host, "@/\\?#\x00 \t\r\n") {
		return false
	}
	if strings.ContainsAny(host, ":[]") {
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.Is6()
	}
	return true
}

func darwinCFString(text string) C.CFStringRef {
	cText := C.CString(text)
	defer C.free(unsafe.Pointer(cText))
	return C.CFStringCreateWithCString(0, cText, C.kCFStringEncodingUTF8)
}

func darwinString(ref C.CFTypeRef) (string, error) {
	var size C.CFIndex
	text := C.copyString(ref, &size)
	if text == nil {
		return "", errors.New("unsupported macOS proxy string")
	}
	defer C.free(unsafe.Pointer(text))
	return C.GoStringN(text, C.int(size)), nil
}

func darwinSCError(operation string) error {
	code := C.SCError()
	if code == C.kSCStatusAccessError {
		return fmt.Errorf("%w: %s requires macOS network settings authorization", ErrUnavailable, operation)
	}
	if code == C.kSCStatusStale {
		return fmt.Errorf("%w: %s", ErrConflict, operation)
	}
	return fmt.Errorf("%s: %s", operation, C.GoString(C.SCErrorString(code)))
}
