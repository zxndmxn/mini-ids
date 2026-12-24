package engine

import (
	"net/netip"

	"github.com/zxndmxn/mini-ids/internal/dns"
)

// NoLogin is the login user of a process that no one logged in to start.
const NoLogin = ^uint32(0)

// ProcID names one process. A pid can be reused; a pid with its start time
// cannot.
type ProcID struct {
	PID   uint32
	Start uint64
}

// Proc is the program behind an event.
type Proc struct {
	ID        ProcID
	PPID      uint32
	UID       uint32
	LoginUID  uint32 // who logged in, kept through sudo; NoLogin if nobody
	Comm      string // the name the process gives itself
	Exe       string // file name of the running program
	Parent    string
	Container string // short container ID, or ""
}

// Exec: a program started.
type Exec struct {
	Proc       Proc
	Filename   string // as given to the kernel
	Path       string // real path of the program; for a script, its interpreter
	Cwd        string
	Script     bool
	NoFile     bool // the program's file is deleted, or only ever was in memory
	StdinPipe  uint64
	StdoutPipe uint64
	Args       []string // nil unless asked for
}

// TCPStart: a program began to connect.
type TCPStart struct {
	Proc   Proc
	Cookie uint64
	Dest   netip.AddrPort
}

// TCPEnd: a connection attempt finished. Running is whatever program was on the
// CPU at that moment. It is often not the one that connected.
type TCPEnd struct {
	Running   Proc
	Cookie    uint64
	Dest      netip.AddrPort
	Connected bool
	Errno     int
}

// UDPSend: the first packet from one socket to one address.
type UDPSend struct {
	Proc Proc
	Dest netip.AddrPort
}

// Lookup: a program read a DNS answer.
type Lookup struct {
	Proc   Proc
	Server netip.Addr
	Answer dns.Answer
}

// DNSServer: this process answers DNS questions from others.
type DNSServer struct{ Proc Proc }
