package main

import (
	"net/netip"
	"time"

	"github.com/zxndmxn/mini-ids/internal/dns"
	"github.com/zxndmxn/mini-ids/internal/engine"
)

// busyMinute replays synthetic events, using documentation addresses and
// names. Its clock advances without waiting.
func busyMinute(advance func(time.Time, any)) time.Time {
	base := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	proc := func(pid uint32, exe, parent string) engine.Proc {
		return engine.Proc{ID: engine.ProcID{PID: pid, Start: uint64(pid)}, UID: 1000,
			LoginUID: 1000, Exe: exe, Parent: parent}
	}
	curl := proc(10, "curl", "sh")
	browser := proc(11, "browser", "sh")
	sh := proc(12, "bash", "sh")
	dig := proc(13, "dig", "sh")
	web := netip.MustParseAddrPort("192.0.2.80:443")
	quic := netip.MustParseAddrPort("198.51.100.20:443")
	for second := range 60 {
		now := base.Add(time.Duration(second) * time.Second)
		for i := range 20 {
			at := now.Add(time.Duration(i) * 10 * time.Millisecond)
			pid := uint32(100 + (second*20+i)*2)
			advance(at, engine.Exec{Proc: proc(pid, "sudo", "sh"), Filename: "/usr/bin/sudo"})
			advance(at, engine.Exec{Proc: proc(pid+1, "stat", "sudo"), Filename: "/usr/bin/stat"})
		}
		at := now.Add(250 * time.Millisecond)
		advance(at, engine.Lookup{Proc: curl, Answer: dns.Answer{
			Name: "api.example", Type: dns.TypeA, Addrs: []netip.Addr{web.Addr()},
		}})
		for i := range 2 {
			cookie := uint64(second*2 + i + 1)
			advance(at, engine.TCPStart{Proc: curl, Cookie: cookie, Dest: web})
			advance(at, engine.TCPEnd{Running: sh, Cookie: cookie, Dest: web, Connected: true})
			advance(at, engine.UDPSend{Proc: browser, Dest: quic})
		}
		if second == 30 {
			// Repeat an identical alert so the replay catches accidental folding.
			temp := engine.Exec{Proc: proc(14, "fixture", "sh"), Path: "/tmp/fixture", Filename: "/tmp/fixture"}
			advance(at, temp)
			advance(at, temp)
			advance(at, engine.Exec{Proc: proc(15, "memory", "sh"), NoFile: true})
			advance(at, engine.Exec{Proc: curl, Filename: "/usr/bin/curl", StdoutPipe: 1})
			advance(at, engine.Exec{Proc: sh, Filename: "/usr/bin/bash", StdinPipe: 1})
			advance(at, engine.TCPStart{Proc: sh, Cookie: 999, Dest: web})
			advance(at, engine.TCPEnd{Cookie: 999, Dest: web, Connected: true})
			advance(at, engine.UDPSend{Proc: dig, Dest: netip.MustParseAddrPort("192.0.2.53:53")})
		}
		advance(now.Add(900*time.Millisecond), nil)
	}
	return base.Add(time.Minute)
}

func replayHost() engine.Host {
	return engine.Host{
		User:       func(uint32) string { return "demo" },
		IsLocal:    func(netip.Addr) bool { return false },
		DNSServers: func() []netip.Addr { return nil },
	}
}
