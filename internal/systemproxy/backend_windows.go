// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const windowsKey = "wininet-lan"
const perConnection = 75

var (
	wininet     = windows.NewLazySystemDLL("wininet.dll")
	queryOption = wininet.NewProc("InternetQueryOptionW")
	setOption   = wininet.NewProc("InternetSetOptionW")
	globalFree  = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
	rasEnum     = windows.NewLazySystemDLL("rasapi32.dll").NewProc("RasEnumConnectionsW")
)

type windowsBackend struct{}
type winOption struct {
	Option uint32
	Value  uintptr
}
type winList struct {
	Size       uint32
	Connection *uint16
	Count      uint32
	Error      uint32
	Options    *winOption
}

func platformBackend() (backend, error) { return windowsBackend{}, nil }
func (windowsBackend) ID() string       { return "wininet-lan" }
func (windowsBackend) Plan(host, port string) []setting {
	address := net.JoinHostPort(host, port)
	b, _ := json.Marshal(winOptions{Flags: 3, Server: "http=" + address + ";https=" + address})
	return []setting{{Key: windowsKey, Value: value{Present: true, Text: string(b)}}}
}

func (windowsBackend) superseded(current, after value) bool {
	return winINETSuperseded(current, after)
}

func (windowsBackend) validateSnapshot(current, desired value) error {
	return validateWinINETSnapshot(current, desired)
}

// WinINet's NULL connection only changes LAN, so refuse active RAS connections
// and policy-managed proxy configuration instead of pretending they were changed.
func windowsSupported() error {
	var size, count uint32
	rc, _, _ := rasEnum.Call(0, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&count)))
	if rc != 0 && rc != 603 {
		return fmt.Errorf("enumerate RAS connections: %w", syscall.Errno(rc))
	}
	if count != 0 || size != 0 {
		return errors.New("Windows system proxy: active RAS connections are unsupported")
	}
	return checkWindowsProxyPolicies(readWindowsPolicy)
}

const (
	internetSettingsPolicy = `Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings`
	internetControlPolicy  = `Software\Policies\Microsoft\Internet Explorer\Control Panel`
)

func readWindowsPolicy(root registry.Key, path, name string) (uint64, error) {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, err
	}
	defer key.Close()
	number, _, err := key.GetIntegerValue(name)
	return number, err
}

func checkWindowsProxyPolicies(read func(registry.Key, string, string) (uint64, error)) error {
	for _, policy := range []struct {
		root       registry.Key
		path, name string
		blocked    uint64
	}{
		{registry.LOCAL_MACHINE, internetSettingsPolicy, "ProxySettingsPerUser", 0},
		{registry.LOCAL_MACHINE, internetControlPolicy, "Proxy", 1},
		{registry.CURRENT_USER, internetControlPolicy, "Proxy", 1},
		{registry.LOCAL_MACHINE, internetControlPolicy, "Autoconfig", 1},
		{registry.CURRENT_USER, internetControlPolicy, "Autoconfig", 1},
	} {
		number, err := read(policy.root, policy.path, policy.name)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read Windows proxy policy %s: %w", policy.name, err)
		}
		if number == policy.blocked {
			return fmt.Errorf("Windows system proxy: managed setting %s is unsupported", policy.name)
		}
	}
	return nil
}

func (windowsBackend) Read(ctx context.Context, key string) (value, error) {
	if err := ctx.Err(); err != nil {
		return value{}, err
	}
	if key != windowsKey {
		return value{}, errors.New("unknown WinINet setting")
	}
	if err := windowsSupported(); err != nil {
		return value{}, err
	}
	opts := []winOption{{Option: 10}, {Option: 2}, {Option: 3}, {Option: 4}}
	list := winList{Size: uint32(unsafe.Sizeof(winList{})), Count: uint32(len(opts)), Options: &opts[0]}
	size := list.Size
	ok, _, err := queryOption.Call(0, perConnection, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return value{}, fmt.Errorf("query WinINet options (option %d): %w", list.Error, err)
	}
	defer func() {
		for _, opt := range opts[1:] {
			if opt.Value != 0 {
				globalFree.Call(opt.Value)
			}
		}
	}()
	str := func(opt *winOption) string {
		// Interpret the string member of INTERNET_PER_CONN_OPTION.Value.
		return windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&opt.Value)))
	}
	state := winOptions{Flags: uint32(opts[0].Value), Server: str(&opts[1]), Bypass: str(&opts[2]), AutoURL: str(&opts[3])}
	// Do not persist strings containing user information, including PAC URLs.
	if strings.Contains(state.Server, "@") || strings.Contains(state.Bypass, "@") || state.AutoURL != "" {
		return value{}, errors.New("Windows system proxy: settings containing credentials are unsupported")
	}
	if state.Flags & ^uint32(15) != 0 {
		return value{}, errors.New("Windows system proxy: unsupported connection flags")
	}
	data, err := json.Marshal(state)
	if err != nil {
		return value{}, err
	}
	return value{Present: true, Text: string(data)}, nil
}

func (windowsBackend) Write(ctx context.Context, key string, v value) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if key != windowsKey || !v.Present {
		return errors.New("invalid WinINet setting")
	}
	if err := windowsSupported(); err != nil {
		return err
	}
	var state winOptions
	if err := json.Unmarshal([]byte(v.Text), &state); err != nil {
		return errors.New("invalid WinINet options")
	}
	if strings.Contains(state.Server, "@") || strings.Contains(state.Bypass, "@") || state.AutoURL != "" || state.Flags & ^uint32(15) != 0 {
		return errors.New("unsupported WinINet options")
	}
	stringsUTF16 := make([][]uint16, 3)
	for i, s := range []string{state.Server, state.Bypass, state.AutoURL} {
		var err error
		stringsUTF16[i], err = windows.UTF16FromString(s)
		if err != nil {
			return errors.New("invalid WinINet string")
		}
	}
	opts := []winOption{{Option: 1, Value: uintptr(state.Flags)}, {Option: 2, Value: uintptr(unsafe.Pointer(&stringsUTF16[0][0]))}, {Option: 3, Value: uintptr(unsafe.Pointer(&stringsUTF16[1][0]))}, {Option: 4, Value: uintptr(unsafe.Pointer(&stringsUTF16[2][0]))}}
	list := winList{Size: uint32(unsafe.Sizeof(winList{})), Count: uint32(len(opts)), Options: &opts[0]}
	ok, _, err := setOption.Call(0, perConnection, uintptr(unsafe.Pointer(&list)), uintptr(list.Size))
	runtime.KeepAlive(stringsUTF16)
	if ok == 0 {
		return fmt.Errorf("set WinINet options (option %d): %w", list.Error, err)
	}
	return nil
}

func (windowsBackend) Notify(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, option := range []uintptr{39, 95, 37} { // SETTINGS_CHANGED, PROXY_SETTINGS_CHANGED, REFRESH
		ok, _, err := setOption.Call(0, option, 0, 0)
		if ok == 0 {
			return fmt.Errorf("notify WinINet option %d: %w", option, err)
		}
	}
	return nil
}
