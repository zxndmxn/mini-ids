package engine

import (
	"net/netip"
	"path"
	"strings"
	"time"
)

var shells = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "fish": true, "ash": true,
	"ksh": true, "ksh93": true, "mksh": true, "tcsh": true, "csh": true, "rbash": true,
}

var downloaders = map[string]bool{"curl": true, "wget": true, "wget2": true}

var tempDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}

func isShell(p Proc) bool {
	return shells[p.Exe] || p.Exe == "busybox" && shells[p.Comm]
}

func (e *Engine) shellConnects(now time.Time, p Proc, did string) {
	e.alert(now, "shell-connects", "%s (%s, pid %d) %s. Shells rarely do this themselves.",
		progName(p), e.host.User(p.UID), p.ID.PID, did)
}

// execAlerts covers temp-exec and no-file-exec.
func (e *Engine) execAlerts(now time.Time, ev Exec, what string) (fired bool) {
	if ev.NoFile {
		e.alert(now, "no-file-exec", "%s, pid %d. The program is not a file on disk: it is in memory only, or was deleted.",
			what, ev.Proc.ID.PID)
		fired = true
	}
	if p := tempPath(ev); p != "" {
		e.alert(now, "temp-exec", "%s, pid %d. It is in a folder anyone can write to: %s", what, ev.Proc.ID.PID, p)
		fired = true
	}
	return fired
}

func tempPath(ev Exec) string {
	given := ev.Filename
	if !path.IsAbs(given) {
		given = path.Join(ev.Cwd, given)
	}
	for _, p := range []string{ev.Path, path.Clean(given)} {
		for _, dir := range tempDirs {
			if strings.HasPrefix(p, dir) {
				return p
			}
		}
	}
	return ""
}

// pipeToShell: curl or wget writes to the very pipe a shell reads from. Either
// one can start first.
func (e *Engine) pipeToShell(now time.Time, ev Exec) {
	var pipe uint64
	if downloaders[ev.Proc.Exe] && ev.StdoutPipe != 0 {
		pipe = ev.StdoutPipe
		if len(e.loaders) < maxTracked {
			e.loaders[pipe] = pipeUse{ev.Proc, now}
		}
	} else if isShell(ev.Proc) && !ev.Script && ev.StdinPipe != 0 {
		pipe = ev.StdinPipe
		if len(e.readers) < maxTracked {
			e.readers[pipe] = pipeUse{ev.Proc, now}
		}
	} else {
		return
	}
	from, ok1 := e.loaders[pipe]
	to, ok2 := e.readers[pipe]
	if _, done := e.piped[pipe]; !ok1 || !ok2 || done {
		return
	}
	e.piped[pipe] = now
	e.alert(now, "pipe-to-shell", "%s feeds straight into %s (%s, pid %d). Whatever it downloads runs unread.",
		progName(from.proc), progName(to.proc), e.host.User(to.proc.UID), to.proc.ID.PID)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// checkDNSServer is odd-dns: a public DNS server this machine is not set to use.
func (e *Engine) checkDNSServer(now time.Time, p Proc, server netip.Addr) {
	if !server.IsGlobalUnicast() || server.IsPrivate() || cgnat.Contains(server) || e.host.IsLocal(server) {
		return
	}
	// systemd's own helper picks servers for the whole machine. Only root can run
	// a program as its user.
	if e.systemResolver(p) {
		return
	}
	for _, s := range e.host.DNSServers() {
		if s == server {
			return
		}
	}
	key := dnsAlertKey{p.ID, server}
	if _, done := e.oddDNS[key]; done {
		return
	}
	e.oddDNS[key] = now
	e.alert(now, "odd-dns", "%s (%s, pid %d) asked DNS server %s, which this machine is not set to use.",
		progName(p), e.host.User(p.UID), p.ID.PID, server)
}

func (e *Engine) systemResolver(p Proc) bool {
	return p.Exe == "systemd-resolved" && e.host.User(p.UID) == "systemd-resolve"
}
