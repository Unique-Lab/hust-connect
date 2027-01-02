// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package platform

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Replace every DNS cmdlet before running the real control flow. No elevation
// or changes to the host's DNS configuration are required.
func fakeScript() string {
	return fakeDNS + strings.NewReplacer("Get-DnsClientNrptRule", "GetFake", "Remove-DnsClientNrptRule", "RemoveFake", "Add-DnsClientNrptRule", "AddFake", "Clear-DnsClientCache", "FlushFake").Replace(nrptScript)
}

func TestDNSLifetime(t *testing.T) {
	for _, mode := range []string{"disconnect", "lost-helper", "conflict", "late-conflict", "partial", "recovery", "before-install"} {
		t.Run(mode, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "events")
			t.Setenv("HC_DNS_LOG", log)
			t.Setenv("HC_DNS_MODE", mode)
			dns, err := startDNS(fakeScript(), 0)
			if err != nil {
				t.Fatal(err)
			}
			if mode != "recovery" {
				err = dns.check([]string{"campus.example"})
				if err == nil && mode != "before-install" {
					err = dns.install()
				}
				switch mode {
				case "conflict", "late-conflict":
					if !errors.Is(err, ErrTUNDNSConflict) {
						t.Errorf("conflict: %v", err)
					}
				case "partial":
					if err == nil {
						t.Error("accepted failed installation")
					}
				default:
					if err != nil {
						t.Error(err)
					}
				}
			}
			if mode == "lost-helper" {
				// EOF is the only notification available after abrupt helper termination.
				dns.input.Close()
				select {
				case <-dns.done:
				case <-time.After(10 * time.Second):
					t.Fatal("orphaned DNS process")
				}
			}
			if err := dns.close(); err != nil {
				t.Error(err)
			}
			data, _ := os.ReadFile(log)
			want := "stale,add,current,"
			if mode == "conflict" || mode == "late-conflict" || mode == "recovery" || mode == "before-install" {
				want = "stale,"
			}
			if string(data) != want {
				t.Fatalf("events %q want %q", data, want)
			}
		})
	}
}

func TestDNSHelperTermination(t *testing.T) {
	if os.Getenv("HC_TEST_HELPER") == "1" {
		guard, err := windows.CreateMutex(nil, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(guard)
		d, err := startDNS(fakeScript(), guard)
		if err != nil {
			t.Fatal(err)
		}
		if err = d.check([]string{"campus.example"}); err != nil {
			t.Fatal(err)
		}
		if err = d.install(); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(os.Getenv("HC_DNS_LOG")+".ready", nil, 0600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Second)
		return
	}
	log := filepath.Join(t.TempDir(), "events")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDNSHelperTermination$")
	cmd.Env = append(os.Environ(), "HC_TEST_HELPER=1", "HC_DNS_LOG="+log)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	wait := func(check func() bool) {
		until := time.Now().Add(10 * time.Second)
		for !check() {
			if time.Now().After(until) {
				t.Fatal("DNS transition timed out")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	wait(func() bool { _, err := os.Stat(log + ".ready"); return err == nil })
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	wait(func() bool { b, _ := os.ReadFile(log); return string(b) == "stale,add,current," })
}

const fakeDNS = `$script:own='stale'
function Record($s){[IO.File]::AppendAllText($env:HC_DNS_LOG,$s+',')}
function GetFake {
 $script:reads++
 if($script:own){[pscustomobject]@{Name=$script:own;Comment=$tag}}
 $n=if($env:HC_DNS_MODE -eq 'conflict'){'.campus.example'}else{'other.example'}
 if($env:HC_DNS_MODE -eq 'late-conflict' -and $script:reads -ge 3){$n='.example'}
 [pscustomobject]@{Name='foreign';Comment='other';Namespace=@($n)}
}
function RemoveFake($Name,[switch]$Force){Record $Name; $script:own=$null}
function AddFake($Namespace,$NameServers,$Comment){
 if($Namespace -notcontains '.campus.example' -or $Namespace -notcontains 'campus.example'){throw 'names'}
 Record 'add';$script:own='current'
 if($env:HC_DNS_MODE -eq 'partial'){throw 'partial'}
}
function FlushFake {}
`
