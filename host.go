package main

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/zxndmxn/mini-ids/internal/dns"
	"github.com/zxndmxn/mini-ids/internal/engine"
)

const maxCachedUsers = 4096
const maxResolverConfig = 64 << 10

// newHost answers the engine's questions from local files and interfaces. It
// never asks the network.
func newHost() engine.Host {
	users := map[uint32]string{}
	var local map[netip.Addr]bool
	var localAt time.Time
	return engine.Host{
		User: func(uid uint32) string {
			if n, ok := users[uid]; ok {
				return n
			}
			n := fmt.Sprintf("uid %d", uid)
			if u, err := user.LookupId(fmt.Sprint(uid)); err == nil {
				n = dns.Clean(u.Username)
			}
			if len(users) == maxCachedUsers {
				clear(users)
			}
			users[uid] = n
			return n
		},
		IsLocal: func(ip netip.Addr) bool {
			if time.Since(localAt) > 10*time.Second {
				local, localAt = map[netip.Addr]bool{}, time.Now()
				addrs, _ := net.InterfaceAddrs()
				for _, a := range addrs {
					if p, err := netip.ParsePrefix(a.String()); err == nil {
						local[p.Addr()] = true
					}
				}
			}
			return local[ip]
		},
		DNSServers: func() []netip.Addr {
			var all []netip.Addr
			for _, f := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
				if b, err := readResolverConfig(f); err == nil {
					all = append(all, nameservers(string(b))...)
				}
			}
			return all
		},
	}
}

func readResolverConfig(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxResolverConfig))
}

func nameservers(conf string) []netip.Addr {
	var all []netip.Addr
	for _, line := range strings.Split(conf, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if ip, err := netip.ParseAddr(f[1]); err == nil {
				all = append(all, ip.WithZone("").Unmap())
			}
		}
	}
	return all
}
