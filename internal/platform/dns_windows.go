// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package platform

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// The child holds the session guard until cleanup finishes, even if its parent
// is killed. An empty input stream means recovery only, never install rules.
const nrptScript = `$ErrorActionPreference='Stop'
$tag='Unique-Lab.hust-connect.TUN.v1'
function RemoveOwned {
 $changed=$false
 foreach($r in @(Get-DnsClientNrptRule)){
  if($r.Comment -ceq $tag){
   Remove-DnsClientNrptRule -Name $r.Name -Force
   $changed=$true
  }
 }
 if($changed){Clear-DnsClientCache}
}
RemoveOwned
[Console]::Out.WriteLine('clean')
$line=[Console]::In.ReadLine()
if(!$line){exit 0}
$domains=@($line | ConvertFrom-Json | ForEach-Object {$_})
$names=@(foreach($d in $domains){$d; '.'+$d})
function CheckConflict {
foreach($r in @(Get-DnsClientNrptRule)){
 foreach($n in $r.Namespace){
  $suffix=$n.Trim('.').ToLowerInvariant()
  foreach($d in $domains){
   if(!$suffix -or $d -eq $suffix -or $d.EndsWith('.'+$suffix) -or $suffix.EndsWith('.'+$d)){
    [Console]::Out.WriteLine('conflict')
    exit 0
   }
  }
 }
}
}
CheckConflict
[Console]::Out.WriteLine('available')
if([Console]::In.ReadLine() -ne 'install'){exit 0}
# The route setup may have taken time. Check again before changing DNS.
CheckConflict
try {
 Add-DnsClientNrptRule -Namespace $names -NameServers '198.19.255.254' -Comment $tag
 Clear-DnsClientCache
 [Console]::Out.WriteLine('ready')
 [void][Console]::In.ReadLine()
} catch {
 [Console]::Out.WriteLine('failed')
} finally {
 RemoveOwned
}`

type dnsSession struct {
	cmd   *exec.Cmd
	input io.WriteCloser
	state chan string
	done  chan struct{}
	err   error
}

func startDNS(script string, guard windows.Handle) (*dnsSession, error) {
	root, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(filepath.Join(root, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if guard != 0 {
		var copy windows.Handle
		proc := windows.CurrentProcess()
		if err := windows.DuplicateHandle(proc, guard, proc, &copy, 0, true, windows.DUPLICATE_SAME_ACCESS); err != nil {
			return nil, err
		}
		defer windows.CloseHandle(copy)
		cmd.SysProcAttr.AdditionalInheritedHandles = []syscall.Handle{syscall.Handle(copy)}
	}
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	d := &dnsSession{cmd: cmd, input: input, state: make(chan string, 2), done: make(chan struct{})}
	go func() {
		scanner := bufio.NewScanner(output)
		for scanner.Scan() {
			select {
			case d.state <- scanner.Text():
			default:
			}
		}
		close(d.state)
		d.err = errors.Join(scanner.Err(), cmd.Wait())
		close(d.done)
	}()
	if err = d.expect("clean"); err != nil {
		return nil, errors.Join(ErrTUNCleanup, err, d.close())
	}
	return d, nil
}

func (d *dnsSession) expect(want string) error {
	select {
	case state := <-d.state:
		if state == want {
			return nil
		}
		if state == "conflict" {
			return ErrTUNDNSConflict
		}
	case <-time.After(20 * time.Second):
	}
	return ErrTUNDNS
}

func (d *dnsSession) check(domains []string) error {
	if err := json.NewEncoder(d.input).Encode(domains); err != nil {
		return errors.Join(ErrTUNDNS, err)
	}
	return d.expect("available")
}

func (d *dnsSession) install() error {
	if _, err := io.WriteString(d.input, "install\n"); err != nil {
		return errors.Join(ErrTUNDNS, err)
	}
	return d.expect("ready")
}

func (d *dnsSession) close() error {
	d.input.Close()
	select {
	case <-d.done:
		if d.err != nil {
			return errors.Join(ErrTUNCleanup, d.err)
		}
		return nil
	case <-time.After(20 * time.Second):
		_ = d.cmd.Process.Kill()
		return ErrTUNCleanup
	}
}
