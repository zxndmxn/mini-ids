package probe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/zxndmxn/mini-ids/internal/dns"
	"github.com/zxndmxn/mini-ids/internal/engine"
)

// These mirror the structs in bpf/probe.bpf.c. TestLayout compares them.

const (
	evExec = iota + 1
	evTCPStart
	evTCPEnd
	evUDPSend
	evDNS
	evDNSServer
)

const (
	nameLen   = 64
	pathParts = 16
	pathHead  = 14
	afInet    = 2
)

type rawProc struct {
	Start    uint64
	PID      uint32
	PPID     uint32
	UID      uint32
	LoginUID uint32
	Comm     [16]byte
	Exe      [nameLen]byte
	Parent   [nameLen]byte
	Cgroup   [4][96]byte
}

type rawWalked struct {
	Count uint32
	Pad   uint32
	Part  [pathParts][nameLen]byte
}

type rawExec struct {
	Type       uint32
	Script     uint32
	Proc       rawProc
	StdinPipe  uint64
	StdoutPipe uint64
	Nlink      uint32
	ArgsLen    uint32
	Filename   [256]byte
	Path       rawWalked
	Cwd        rawWalked
	Args       [512]byte
}

type rawNet struct {
	Type      uint32
	Err       int32
	Proc      rawProc
	Cookie    uint64
	Addr      [16]byte
	Family    uint16
	Port      uint16
	Connected uint32
}

type rawDNS struct {
	Type    uint32
	Len     uint32
	Proc    rawProc
	Server  [16]byte
	Family  uint16
	Pad     uint16
	FullLen uint32
	Data    [1232]byte
}

var errUnreadable = errors.New("unreadable event")

// decode turns bytes from the kernel into an engine event.
func decode(b []byte) (any, error) {
	if len(b) < 4 {
		return nil, errUnreadable
	}
	switch typ := binary.NativeEndian.Uint32(b); typ {
	case evExec:
		var r rawExec
		if _, err := binary.Decode(b, binary.NativeEndian, &r); err != nil {
			return nil, err
		}
		ev := engine.Exec{
			Proc:      r.Proc.proc(),
			Filename:  text(r.Filename[:]),
			Path:      r.Path.path(),
			Cwd:       r.Cwd.path(),
			Script:    r.Script != 0,
			NoFile:    r.Nlink == 0,
			StdinPipe: r.StdinPipe, StdoutPipe: r.StdoutPipe,
		}
		if n := int(r.ArgsLen); n > 0 && n <= len(r.Args) {
			for _, a := range bytes.Split(bytes.TrimSuffix(r.Args[:n], []byte{0}), []byte{0}) {
				ev.Args = append(ev.Args, dns.Clean(string(a)))
			}
			if n == len(r.Args) {
				ev.Args = append(ev.Args, "…")
			}
		}
		return ev, nil
	case evTCPStart, evTCPEnd, evUDPSend, evDNSServer:
		var r rawNet
		if _, err := binary.Decode(b, binary.NativeEndian, &r); err != nil {
			return nil, err
		}
		p, dest := r.Proc.proc(), netip.AddrPortFrom(addr(r.Family, r.Addr), r.Port)
		switch typ {
		case evTCPStart:
			return engine.TCPStart{Proc: p, Cookie: r.Cookie, Dest: dest}, nil
		case evTCPEnd:
			return engine.TCPEnd{Running: p, Cookie: r.Cookie, Dest: dest, Connected: r.Connected != 0, Errno: int(r.Err)}, nil
		case evUDPSend:
			return engine.UDPSend{Proc: p, Dest: dest}, nil
		}
		return engine.DNSServer{Proc: p}, nil
	case evDNS:
		var r rawDNS
		if _, err := binary.Decode(b, binary.NativeEndian, &r); err != nil {
			return nil, err
		}
		if int(r.Len) > len(r.Data) {
			return nil, errUnreadable
		}
		a, err := dns.Parse(r.Data[:r.Len])
		if err != nil {
			return nil, fmt.Errorf("DNS answer: %w", err)
		}
		return engine.Lookup{Proc: r.Proc.proc(), Server: addr(r.Family, r.Server), Answer: a}, nil
	}
	return nil, errUnreadable
}

func (r *rawProc) proc() engine.Proc {
	p := engine.Proc{
		ID:       engine.ProcID{PID: r.PID, Start: r.Start},
		PPID:     r.PPID,
		UID:      r.UID,
		LoginUID: r.LoginUID,
		Comm:     text(r.Comm[:]),
		Exe:      text(r.Exe[:]),
		Parent:   text(r.Parent[:]),
	}
	for i := range r.Cgroup {
		if p.Container = containerID(text(r.Cgroup[i][:])); p.Container != "" {
			break
		}
	}
	return p
}

// A container's cgroup is named after its 64-digit ID, as in
// libpod-<id>.scope, docker-<id>.scope or just <id>. conmon is Podman's own
// helper and runs on the host.
var containerRE = regexp.MustCompile(`(?:^|-)([0-9a-f]{64})(?:\.scope)?$`)

func containerID(cgroup string) string {
	m := containerRE.FindStringSubmatch(cgroup)
	if m == nil || strings.Contains(cgroup, "conmon") {
		return ""
	}
	return m[1][:12]
}

func (w *rawWalked) path() string {
	n := int(w.Count)
	if n == 0 {
		return "/"
	}
	var parts []string
	add := func(slot int) { parts = append(parts, text(w.Part[slot][:])) }
	if n > pathParts {
		// Slots 14 and 15 hold the two parts nearest the root; the middle is lost.
		add(pathHead + (n-1)&1)
		add(pathHead + (n-2)&1)
		parts = append(parts, "…")
		n = pathHead
	}
	for i := n - 1; i >= 0; i-- {
		add(i)
	}
	return "/" + strings.Join(parts, "/")
}

func addr(family uint16, b [16]byte) netip.Addr {
	if family == afInet {
		return netip.AddrFrom4([4]byte(b[:4]))
	}
	return netip.AddrFrom16(b).Unmap()
}

func text(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return dns.Clean(string(b))
}
