package engine

import (
	"net/netip"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zxndmxn/mini-ids/internal/dns"
)

type rig struct {
	t     *testing.T
	e     *Engine
	now   time.Time
	lines []string
}

func newRig(t *testing.T) *rig {
	r := &rig{t: t, now: time.Unix(1_800_000_000, 0)}
	users := map[uint32]string{0: "root", 990: "systemd-resolve", 1000: "ann"}
	r.e = New(Host{
		User:       func(u uint32) string { return users[u] },
		IsLocal:    func(a netip.Addr) bool { return a == ip("192.0.2.1") },
		DNSServers: func() []netip.Addr { return []netip.Addr{ip("127.0.0.53"), ip("9.9.9.9")} },
	}, func(l Line) { r.lines = append(r.lines, l.Text) })
	return r
}

// do sends events one millisecond apart.
func (r *rig) do(events ...any) *rig {
	for _, ev := range events {
		r.now = r.now.Add(time.Millisecond)
		r.e.Handle(r.now, ev)
	}
	return r
}

func (r *rig) wait(d time.Duration) *rig {
	r.now = r.now.Add(d)
	r.e.Tick(r.now)
	return r
}

func (r *rig) want(lines ...string) {
	r.t.Helper()
	r.wait(time.Second)
	if len(lines) != len(r.lines) || len(lines) > 0 && !reflect.DeepEqual(lines, r.lines) {
		r.t.Fatalf("got:\n  %s\nwant:\n  %s", strings.Join(r.lines, "\n  "), strings.Join(lines, "\n  "))
	}
}

func ip(s string) netip.Addr     { return netip.MustParseAddr(s) }
func at(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
func prog(pid uint32, exe string) Proc {
	return Proc{ID: ProcID{pid, uint64(pid)}, UID: 1000, LoginUID: 1000, Comm: exe, Exe: exe, Parent: "bash"}
}
func ans(p Proc, name string, addrs ...string) Lookup {
	l := Lookup{Proc: p, Answer: dns.Answer{Name: name, Type: dns.TypeA}}
	for _, a := range addrs {
		l.Answer.Addrs = append(l.Answer.Addrs, ip(a))
	}
	return l
}
func start(p Proc, cookie uint64, dest string) TCPStart { return TCPStart{p, cookie, at(dest)} }
func end(running Proc, cookie uint64, dest string) TCPEnd {
	return TCPEnd{Running: running, Cookie: cookie, Dest: at(dest), Connected: true}
}

func TestStory(t *testing.T) {
	curl := prog(10, "curl")
	noIPv6 := ans(curl, "github.com")
	noIPv6.Answer.Type = dns.TypeAAAA
	newRig(t).do(
		Exec{Proc: curl, Filename: "/usr/bin/curl", Path: "/usr/bin/curl"},
		ans(curl, "github.com", "140.82.112.3"),
		noIPv6,
		start(curl, 1, "140.82.112.3:443"),
		end(curl, 1, "140.82.112.3:443"),
	).want(
		"ann ran curl (from bash)",
		"curl looked up github.com, got 140.82.112.3",
		"curl connected to github.com on port 443",
	)
}

// The kernel often finishes a connection while another program is on the CPU.
// The line must name the program that began it.
func TestFinishSeenWhileAnotherProgramRuns(t *testing.T) {
	curl, ssh := prog(10, "curl"), prog(11, "ssh")
	busy, idle := prog(99, "bash"), Proc{Comm: "swapper/3", Exe: "swapper/3"}
	refused := TCPEnd{Running: busy, Cookie: 2, Dest: at("198.51.100.7:22"), Errno: int(syscall.ECONNREFUSED)}
	newRig(t).do(
		start(curl, 1, "198.51.100.7:443"),
		start(ssh, 2, "198.51.100.7:22"),
		refused,                          // while bash runs: no shell alert either
		end(idle, 1, "198.51.100.7:443"), // while nothing runs
	).want(
		"ssh tried to connect to 198.51.100.7 on port 22 (no name seen), refused",
		"curl connected to 198.51.100.7 on port 443 (no name seen)",
	)
}

func TestFinishWithoutStartBlamesNobody(t *testing.T) {
	newRig(t).do(end(prog(99, "bash"), 5, "198.51.100.7:443")).want(
		"an unknown program (it began before mini-ids did, or the start was missed) connected to 198.51.100.7 on port 443 (no name seen)")
}

func TestLikely(t *testing.T) {
	a, b := prog(10, "firefox"), prog(11, "git")
	const addr = "198.51.100.7:443"
	t.Run("another program looked it up", func(t *testing.T) {
		newRig(t).do(ans(a, "one.example", "198.51.100.7")).wait(time.Second).do(start(b, 1, addr), end(b, 1, addr)).want(
			"firefox looked up one.example, got 198.51.100.7",
			"git connected to likely one.example on port 443")
	})
	t.Run("two names share the address", func(t *testing.T) {
		newRig(t).do(ans(a, "one.example", "198.51.100.7")).wait(time.Second).
			do(ans(a, "two.example", "198.51.100.7")).wait(time.Second).do(start(a, 1, addr), end(a, 1, addr)).want(
			"firefox looked up one.example, got 198.51.100.7",
			"firefox looked up two.example, got 198.51.100.7",
			"firefox connected to likely two.example on port 443")
	})
	t.Run("a reused pid is another program", func(t *testing.T) {
		later := a
		later.ID.Start++
		newRig(t).do(ans(a, "one.example", "198.51.100.7")).wait(time.Second).do(start(later, 1, addr), end(later, 1, addr)).want(
			"firefox looked up one.example, got 198.51.100.7",
			"firefox connected to likely one.example on port 443")
	})
	t.Run("another process got the same address for a different name", func(t *testing.T) {
		newRig(t).do(ans(a, "one.example", "198.51.100.7")).wait(time.Second).
			do(ans(b, "two.example", "198.51.100.7")).wait(time.Second).do(start(a, 1, addr), end(a, 1, addr)).want(
			"firefox looked up one.example, got 198.51.100.7",
			"git looked up two.example, got 198.51.100.7",
			"firefox connected to likely one.example on port 443")
	})
}

// The program asks 127.0.0.53, and that helper asks upstream for the same name.
func TestLocalHelper(t *testing.T) {
	curl := prog(10, "curl")
	helper := Proc{ID: ProcID{5, 5}, UID: 990, LoginUID: NoLogin, Exe: "systemd-resolved"}
	client := ans(curl, "github.com", "140.82.112.3")
	client.Server = ip("127.0.0.53")
	clientAAAA := ans(curl, "github.com")
	clientAAAA.Answer.Type = dns.TypeAAAA
	clientAAAA.Server = client.Server
	r := newRig(t).do(
		UDPSend{curl, at("127.0.0.53:53")},
		UDPSend{helper, at("8.8.8.8:53")}, // its choice of server is not odd
		ans(helper, "github.com", "140.82.112.3"),
		DNSServer{helper},
		client,
	).wait(lookupHold).do(
		ans(helper, "github.com"), // IPv6 half
		clientAAAA,
	)
	r.want("curl looked up github.com, got 140.82.112.3")
	// Its own lookups are still shown.
	r.lines = nil
	r.do(ans(helper, "own.example", "198.51.100.9")).want("systemd-resolved looked up own.example, got 198.51.100.9")
}

func TestLookupResults(t *testing.T) {
	p := prog(10, "dig")
	nx := ans(p, "nope.invalid")
	nx.Answer.Rcode = dns.RcodeNXDomain
	fail := ans(p, "broken.example")
	fail.Answer.Rcode = 2
	newRig(t).do(nx).wait(time.Second).do(fail).wait(time.Second).do(ans(p, "empty.example")).wait(time.Second).
		do(ans(p, "many.example", "198.51.100.1", "198.51.100.2", "198.51.100.3")).want(
		"dig looked up nope.invalid, no such name",
		"dig looked up broken.example, the DNS server failed (code 2)",
		"dig looked up empty.example, it has no address",
		"dig looked up many.example, got 198.51.100.1 and 2 more")
}

func TestUDP(t *testing.T) {
	p := prog(10, "firefox")
	newRig(t).do(
		UDPSend{p, at("198.51.100.7:443")}, UDPSend{p, at("198.51.100.7:443")},
		UDPSend{p, at("127.0.0.1:5000")}, UDPSend{p, at("192.0.2.1:5000")}, UDPSend{p, at("239.255.255.250:1900")},
	).want(
		"firefox opened UDP to 198.51.100.7 on port 443 (no name seen)",
		"firefox opened UDP to 198.51.100.7 on port 443 (no name seen)",
		"firefox opened UDP to this machine on port 5000",
		"firefox opened UDP to this machine on port 5000",
		"firefox opened UDP to 239.255.255.250 on port 1900 (a group address on the local network)")
}

func TestExecWording(t *testing.T) {
	apt := prog(10, "apt")
	apt.UID, apt.Parent = 0, "sudo"
	py := prog(11, "python3.12")
	py.Container = "3f2a1b9c04de"
	newRig(t).do(
		Exec{Proc: apt, Filename: "/usr/bin/apt"},
		Exec{Proc: py, Filename: "./serve.py", Cwd: "/app", Script: true},
		Exec{Proc: prog(12, "tool"), Filename: "/dev/fd/7", Args: []string{"tool", "-x", "y"}},
	).want(
		"root ran apt (from sudo, started by ann)",
		"ann ran serve.py, a script in container 3f2a1b9c04de (from bash)",
		"ann ran tool -x y (from bash)")
}

func alerts(lines []string) (rules []string) {
	for _, l := range lines {
		if rest, ok := strings.CutPrefix(l, "ALERT "); ok {
			rule, _, _ := strings.Cut(rest, ":")
			rules = append(rules, rule)
		}
	}
	return rules
}

func TestRules(t *testing.T) {
	curl, bash, sh, dig := prog(10, "curl"), prog(11, "bash"), prog(12, "dash"), prog(13, "dig")
	box := prog(14, "busybox")
	box.Comm = "sh"
	fake := prog(15, "systemd-resolved") // the name alone earns nothing
	const far = "203.0.113.50:4444"
	run := func(p Proc, file, cwd, real string) Exec {
		return Exec{Proc: p, Filename: file, Cwd: cwd, Path: real}
	}
	pipeFrom := Exec{Proc: curl, Filename: "/usr/bin/curl", StdoutPipe: 7}
	pipeTo := Exec{Proc: bash, Filename: "/usr/bin/bash", StdinPipe: 7}
	script := pipeTo
	script.Script = true
	for _, c := range []struct {
		name   string
		events []any
		want   string
	}{
		{"shell connects", []any{start(bash, 1, far), end(bash, 1, far)}, "shell-connects"},
		{"busybox shell connects", []any{start(box, 1, far), end(box, 1, far)}, "shell-connects"},
		{"shell sends UDP", []any{UDPSend{sh, at(far)}}, "shell-connects"},
		{"shell to this machine", []any{start(bash, 1, "127.0.0.1:80"), end(bash, 1, "127.0.0.1:80")}, ""},
		{"curl connects", []any{start(curl, 1, far), end(curl, 1, far)}, ""},

		{"runs from /tmp", []any{run(dig, "/tmp/x", "/", "/tmp/x")}, "temp-exec"},
		{"relative path", []any{run(dig, "./x", "/dev/shm", "/dev/shm/x")}, "temp-exec"},
		{"script in /var/tmp", []any{run(bash, "./x.sh", "/var/tmp/a", "/usr/bin/bash")}, "temp-exec"},
		{"dot dot into /tmp", []any{run(bash, "../tmp/x.sh", "/home", "/usr/bin/bash")}, "temp-exec"},
		{"link to a file in /tmp", []any{run(dig, "/home/ann/x", "/", "/tmp/x")}, "temp-exec"},
		{"only named like it", []any{run(dig, "/home/ann/tmp/x", "/", "/home/ann/tmp/x")}, ""},
		{"working in /tmp", []any{run(dig, "/usr/bin/dig", "/tmp", "/usr/bin/dig")}, ""},

		{"no file", []any{Exec{Proc: dig, Filename: "/proc/self/fd/3", NoFile: true}}, "no-file-exec"},

		{"curl then shell", []any{pipeFrom, pipeTo}, "pipe-to-shell"},
		{"shell then curl", []any{pipeTo, pipeFrom}, "pipe-to-shell"},
		{"told once per pipe", []any{pipeFrom, pipeTo, pipeTo}, "pipe-to-shell"},
		{"script reads the data", []any{pipeFrom, script}, ""},
		{"different pipes", []any{pipeFrom, Exec{Proc: bash, Filename: "/bin/bash", StdinPipe: 8}}, ""},

		{"public DNS server", []any{UDPSend{dig, at("8.8.8.8:53")}, UDPSend{dig, at("8.8.8.8:53")}}, "odd-dns"},
		{"DNS over TLS", []any{start(dig, 1, "8.8.8.8:853"), end(dig, 1, "8.8.8.8:853")}, "odd-dns"},
		{"helper's name, wrong user", []any{UDPSend{fake, at("8.8.8.8:53")}}, "odd-dns"},
		{"the DNS server in use", []any{UDPSend{dig, at("9.9.9.9:53")}}, ""},
		{"DNS server at home", []any{UDPSend{dig, at("192.168.1.1:53")}}, ""},
		{"local helper", []any{UDPSend{dig, at("127.0.0.53:53")}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).do(c.events...)
			if got := strings.Join(alerts(r.lines), " "); got != c.want {
				t.Fatalf("alerts %q, want %q\n%s", got, c.want, strings.Join(r.lines, "\n"))
			}
		})
	}
}

func TestMemoryIsBounded(t *testing.T) {
	r := newRig(t)
	for i := uint32(0); i < 50_000; i++ {
		p := prog(i, "x")
		a := netip.AddrFrom4([4]byte{198, byte(i >> 16), byte(i >> 8), byte(i)})
		d := netip.AddrPortFrom(a, 443)
		r.now = r.now.Add(time.Microsecond)
		for _, ev := range []any{
			Lookup{Proc: p, Answer: dns.Answer{Name: a.String(), Type: 1, Addrs: []netip.Addr{a}}},
			UDPSend{p, d}, TCPStart{p, uint64(i), d}, DNSServer{p},
			Exec{Proc: prog(i, "curl"), StdoutPipe: uint64(i) + 1},
		} {
			r.e.Handle(r.now, ev)
		}
		r.lines = r.lines[:0]
	}
	e := r.e
	for name, n := range map[string]int{"pending": len(e.pending), "printed": len(e.printed), "udp": len(e.udp), "tcp": len(e.tcp),
		"servers": len(e.servers), "loaders": len(e.loaders), "names": e.names.count} {
		if n > 2*maxNames+1 {
			t.Errorf("%s kept %d", name, n)
		}
	}
	r.wait(2 * nameLife)
	if n := len(e.pending) + len(e.printed) + len(e.udp) + len(e.tcp) + len(e.loaders) + e.names.count; n != 0 {
		t.Errorf("%d entries never forgotten", n)
	}
}
