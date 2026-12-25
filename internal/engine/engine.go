// Package engine turns events into plain lines and alerts. It needs no root and
// touches nothing outside itself, so all of it can be tested with made-up events.
package engine

import (
	"fmt"
	"net/netip"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/zxndmxn/mini-ids/internal/dns"
)

const (
	lookupHold = 200 * time.Millisecond // wait for the second half (IPv6) of a lookup
	helperHold = time.Second            // give the local stub time to deliver its answer
	udpRepeat  = time.Minute            // same program, same UDP address: one line
	nameLife   = time.Hour
	pipeLife   = 10 * time.Minute
	tcpLife    = 10 * time.Minute
	maxNames   = 20000
	maxTracked = 20000
	maxPending = 200 // lookups waiting at once; every event looks through them
)

// Line is one line of output.
type Line struct {
	Time        time.Time
	Alert       bool
	Kind        LineKind
	Text        string
	UID         uint32
	Destination netip.AddrPort
	Answers     string
}

type LineKind uint8

const (
	ProgramStart LineKind = iota + 1
	Connection
	NameLookup
)

// Host answers questions about this machine.
type Host struct {
	User       func(uid uint32) string
	IsLocal    func(netip.Addr) bool // one of this machine's own addresses
	DNSServers func() []netip.Addr   // the DNS servers this machine is set to use
}

type tcpAttempt struct {
	proc Proc
	at   time.Time
}

type lookupKey struct {
	proc ProcID
	name string
}

type lookupState struct {
	proc  Proc
	name  string
	typ   uint16
	pair  bool
	rcode int
	addrs []netip.Addr
	at    time.Time
}

type printedLookup struct {
	at  time.Time
	typ uint16
}

type udpKey struct {
	proc ProcID
	dest netip.AddrPort
}

type dnsAlertKey struct {
	proc   ProcID
	server netip.Addr
}

type pipeUse struct {
	proc Proc
	at   time.Time
}

type Engine struct {
	host Host
	out  func(Line)

	tcp         map[uint64]tcpAttempt
	pending     map[lookupKey]*lookupState // lookups not printed yet
	printed     map[lookupKey]printedLookup
	servers     map[ProcID]time.Time
	stubReplies map[string]time.Time
	udp         map[udpKey]time.Time
	oddDNS      map[dnsAlertKey]time.Time
	loaders     map[uint64]pipeUse // pipe written by curl or wget
	readers     map[uint64]pipeUse // pipe read by a shell
	piped       map[uint64]time.Time
	names       names
	lastTidy    time.Time
}

func New(host Host, out func(Line)) *Engine {
	return &Engine{
		host: host, out: out,
		tcp:         map[uint64]tcpAttempt{},
		pending:     map[lookupKey]*lookupState{},
		printed:     map[lookupKey]printedLookup{},
		servers:     map[ProcID]time.Time{},
		stubReplies: map[string]time.Time{},
		udp:         map[udpKey]time.Time{},
		oddDNS:      map[dnsAlertKey]time.Time{},
		loaders:     map[uint64]pipeUse{},
		readers:     map[uint64]pipeUse{},
		piped:       map[uint64]time.Time{},
	}
}

// Handle takes one event.
func (e *Engine) Handle(now time.Time, ev any) {
	switch ev := ev.(type) {
	case Exec:
		e.exec(now, ev)
	case TCPStart:
		e.flushLookups(now, func(l *lookupState) bool { return l.proc.ID == ev.Proc.ID })
		if len(e.tcp) < maxTracked {
			e.tcp[ev.Cookie] = tcpAttempt{ev.Proc, now}
		}
	case TCPEnd:
		e.tcpEnd(now, ev)
	case UDPSend:
		e.udpSend(now, ev)
	case Lookup:
		e.lookup(now, ev)
	case DNSServer:
		e.servers[ev.Proc.ID] = now
	}
	e.Tick(now)
}

// Tick prints lookups that have waited long enough and forgets old state. Call
// it often, also when nothing happens.
func (e *Engine) Tick(now time.Time) {
	e.flushLookups(now, func(l *lookupState) bool {
		if e.resolver(l.proc) {
			return now.Sub(l.at) >= helperHold
		}
		return now.Sub(l.at) >= lookupHold
	})
	// These only stop repeated lines. In a flood, forgetting them costs a few
	// repeats; keeping them would cost memory without end.
	if len(e.pending) > maxPending {
		e.Finish(now)
	}
	if len(e.printed) > maxTracked {
		clear(e.printed)
	}
	if len(e.udp) > maxTracked {
		clear(e.udp)
	}
	if len(e.oddDNS) > maxTracked {
		clear(e.oddDNS)
	}
	if len(e.piped) > maxTracked {
		clear(e.piped)
	}
	if len(e.servers) > maxTracked {
		clear(e.servers)
	}
	if len(e.stubReplies) > maxTracked {
		clear(e.stubReplies)
	}
	if now.Sub(e.lastTidy) < 10*time.Second {
		return
	}
	e.lastTidy = now
	for k, v := range e.printed {
		if now.Sub(v.at) > lookupHold {
			delete(e.printed, k)
		}
	}
	for k, v := range e.tcp {
		if now.Sub(v.at) > tcpLife {
			delete(e.tcp, k)
		}
	}
	for _, m := range []map[uint64]pipeUse{e.loaders, e.readers} {
		for k, v := range m {
			if now.Sub(v.at) > pipeLife {
				delete(m, k)
			}
		}
	}
	forget(e.udp, now, udpRepeat)
	forget(e.stubReplies, now, helperHold)
	forget(e.oddDNS, now, nameLife)
	forget(e.piped, now, nameLife)
	e.names.tidy(now)
}

// Finish prints what is still waiting.
func (e *Engine) Finish(now time.Time) {
	e.flushLookups(now, func(*lookupState) bool { return true })
}

func forget[K comparable](m map[K]time.Time, now time.Time, life time.Duration) {
	for k, at := range m {
		if now.Sub(at) > life {
			delete(m, k)
		}
	}
}

func (e *Engine) alert(now time.Time, rule, format string, args ...any) {
	e.out(Line{Time: now, Alert: true, Text: "ALERT " + rule + ": " + fmt.Sprintf(format, args...)})
}

func (e *Engine) exec(now time.Time, ev Exec) {
	what := e.host.User(ev.Proc.UID) + " ran " + ranName(ev)
	if ev.Script {
		what += ", a script"
	}
	if ev.Proc.Container != "" {
		what += " in container " + ev.Proc.Container
	}
	var notes []string
	if ev.Proc.Parent != "" {
		notes = append(notes, "from "+ev.Proc.Parent)
	}
	if l := ev.Proc.LoginUID; l != NoLogin && l != ev.Proc.UID {
		notes = append(notes, "started by "+e.host.User(l))
	}
	if len(notes) > 0 {
		what += " (" + strings.Join(notes, ", ") + ")"
	}
	if !e.execAlerts(now, ev, what) {
		e.out(Line{Time: now, Kind: ProgramStart, Text: what, UID: ev.Proc.UID})
	}
	e.pipeToShell(now, ev)
}

func ranName(ev Exec) string {
	name := path.Base(ev.Filename)
	if ev.Filename == "" || strings.HasPrefix(ev.Filename, "/dev/fd/") || strings.HasPrefix(ev.Filename, "/proc/") {
		name = ev.Proc.Exe
	}
	if len(ev.Args) > 1 {
		name += " " + strings.Join(ev.Args[1:], " ")
	}
	return name
}

func (e *Engine) tcpEnd(now time.Time, ev TCPEnd) {
	who := "an unknown program (it began before mini-ids did, or the start was missed)"
	start, known := e.tcp[ev.Cookie]
	delete(e.tcp, ev.Cookie)
	if known {
		who = progName(start.proc)
	}
	where := e.where(now, start.proc, ev.Dest)
	verb, how := "connected to ", ""
	if !ev.Connected {
		verb, how = "tried to connect to ", ", "+failure(ev.Errno)
	}
	if known && isShell(start.proc) && !e.local(ev.Dest.Addr()) {
		e.shellConnects(now, start.proc, verb+where+how)
	} else {
		e.out(Line{Time: now, Kind: Connection, Text: who + " " + verb + where + how,
			UID: start.proc.UID, Destination: ev.Dest})
	}
	if known && (ev.Dest.Port() == 53 || ev.Dest.Port() == 853) {
		e.checkDNSServer(now, start.proc, ev.Dest.Addr())
	}
}

func failure(errno int) string {
	switch syscall.Errno(errno) {
	case 0:
		return "gave up"
	case syscall.ECONNREFUSED:
		return "refused"
	case syscall.ETIMEDOUT:
		return "no answer"
	case syscall.EHOSTUNREACH, syscall.ENETUNREACH:
		return "unreachable"
	}
	return "failed: " + syscall.Errno(errno).Error()
}

func (e *Engine) udpSend(now time.Time, ev UDPSend) {
	if ev.Dest.Port() == 53 { // shown as a lookup when the answer comes
		e.checkDNSServer(now, ev.Proc, ev.Dest.Addr())
		return
	}
	e.flushLookups(now, func(l *lookupState) bool { return l.proc.ID == ev.Proc.ID })
	key := udpKey{ev.Proc.ID, ev.Dest}
	at, seen := e.udp[key]
	repeat := seen && now.Sub(at) < udpRepeat
	if !repeat {
		e.udp[key] = now
	}
	where := e.where(now, ev.Proc, ev.Dest)
	if isShell(ev.Proc) && !e.local(ev.Dest.Addr()) {
		if !repeat {
			e.shellConnects(now, ev.Proc, "opened UDP to "+where)
		}
		return
	}
	e.out(Line{Time: now, Kind: Connection, Text: progName(ev.Proc) + " opened UDP to " + where,
		UID: ev.Proc.UID, Destination: ev.Dest})
}

func (e *Engine) lookup(now time.Time, ev Lookup) {
	a := ev.Answer
	for _, ip := range a.Addrs {
		e.names.add(name{ev.Proc.ID, ip, a.Name, now})
	}
	if e.resolver(ev.Proc) {
		// A later A or AAAA answer at the helper can arrive after the client
		// received its first answer. Keep its addresses without a second line.
		if at, ok := e.stubReplies[a.Name]; ok && now.Sub(at) <= helperHold {
			return
		}
	} else if ev.Server.IsLoopback() {
		e.stubReplies[a.Name] = now
		for k, l := range e.pending {
			if k.name == a.Name && e.resolver(l.proc) {
				delete(e.pending, k)
			}
		}
	}
	key := lookupKey{ev.Proc.ID, a.Name}
	l := e.pending[key]
	if l != nil && (l.pair || !addressPair(l.typ, a.Type)) {
		e.emitLookup(now, key, l)
		l = nil
	}
	if l == nil {
		// An empty reply for the other family can follow a TCP start that
		// already flushed the first answer.
		done := e.printed[key]
		if a.Rcode == dns.RcodeOK && len(a.Addrs) == 0 && addressPair(done.typ, a.Type) && now.Sub(done.at) <= lookupHold {
			delete(e.printed, key)
			return
		}
		e.pending[key] = &lookupState{proc: ev.Proc, name: a.Name, typ: a.Type, rcode: a.Rcode, addrs: a.Addrs, at: now}
		return
	}
	l.pair = true
	l.addrs = append(l.addrs, a.Addrs...)
	if a.Rcode == dns.RcodeOK {
		l.rcode = dns.RcodeOK
	}
	if a.Type == dns.TypeA || a.Type == dns.TypeAAAA {
		l.typ = a.Type
	}
}

func addressPair(first, second uint16) bool {
	return first == dns.TypeA && second == dns.TypeAAAA || first == dns.TypeAAAA && second == dns.TypeA
}

func (e *Engine) flushLookups(now time.Time, ready func(*lookupState) bool) {
	for k, l := range e.pending {
		if ready(l) {
			e.emitLookup(now, k, l)
		}
	}
}

func (e *Engine) emitLookup(now time.Time, key lookupKey, l *lookupState) {
	delete(e.pending, key)
	delete(e.printed, key)
	if !l.pair && len(l.addrs) > 0 {
		e.printed[key] = printedLookup{now, l.typ}
	}
	var answers string
	if len(l.addrs) > 1 {
		answers = fmt.Sprint(l.addrs)
	}
	e.out(Line{Time: l.at, Kind: NameLookup, UID: l.proc.UID, Answers: answers,
		Text: fmt.Sprintf("%s looked up %s, %s", progName(l.proc), l.name, l.result())})
}
func (e *Engine) resolver(p Proc) bool {
	_, known := e.servers[p.ID]
	return known || e.systemResolver(p)
}

func (l *lookupState) result() string {
	switch {
	case len(l.addrs) == 1:
		return "got " + l.addrs[0].String()
	case len(l.addrs) > 1:
		return fmt.Sprintf("got %s and %d more", l.addrs[0], len(l.addrs)-1)
	case l.rcode == dns.RcodeNXDomain:
		return "no such name"
	case l.rcode != dns.RcodeOK:
		return fmt.Sprintf("the DNS server failed (code %d)", l.rcode)
	case l.typ == dns.TypeA || l.typ == dns.TypeAAAA:
		return "it has no address"
	}
	return "asked for something other than an address"
}

func (e *Engine) local(ip netip.Addr) bool {
	return ip.IsLoopback() || ip.IsUnspecified() || e.host.IsLocal(ip)
}

// where names a destination, and says "likely" when the name is a guess.
func (e *Engine) where(now time.Time, p Proc, dest netip.AddrPort) string {
	ip := dest.Addr()
	port := fmt.Sprintf(" on port %d", dest.Port())
	switch {
	case ip.IsLoopback() && p.Container != "":
		return "its own container" + port
	case e.local(ip):
		return "this machine" + port
	case ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return ip.String() + port + " (a group address on the local network)"
	}
	name, sure := e.names.find(now, p.ID, ip)
	switch {
	case name == "":
		return ip.String() + port + " (no name seen)"
	case !sure:
		return "likely " + name + port
	}
	return name + port
}

func progName(p Proc) string {
	name := p.Exe
	if name == "" {
		name = p.Comm
	}
	if p.Container != "" {
		name += " in container " + p.Container
	}
	return name
}
