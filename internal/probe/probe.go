// Package probe loads the kernel side of mini-ids, reads its events and gives
// up root.
package probe

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// Compiled from bpf/probe.bpf.c by bpf/build.sh.
//
//go:embed probe.bpf.o
var object []byte

type Probe struct {
	coll       *ebpf.Collection
	links      []link.Link
	reader     *ringbuf.Reader
	rec        ringbuf.Record
	unreadable uint64
}

// Open loads the hooks. It needs CAP_BPF and CAP_PERFMON; everything after it
// does not.
func Open(withArgs bool) (*Probe, error) {
	var system unix.Utsname
	if err := unix.Uname(&system); err != nil {
		return nil, fmt.Errorf("reading the kernel version: %w", err)
	}
	release := unix.ByteSliceToString(system.Release[:])
	if err := checkKernelRelease(release); err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	if withArgs {
		if err := spec.Variables["want_args"].Set(uint32(1)); err != nil {
			return nil, err
		}
	}
	p := &Probe{}
	if p.coll, err = ebpf.NewCollection(spec); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("Linux %s refused to load the tracing programs. Run with sudo on the host and check whether kernel lockdown or a container policy blocks BPF: %w", release, err)
		}
		return nil, fmt.Errorf("Linux %s could not load the tracing programs. mini-ids needs kernel BTF (type information) and BPF tracing support: %w", release, err)
	}
	if p.reader, err = ringbuf.NewReader(p.coll.Maps["events"]); err != nil {
		p.Close()
		return nil, err
	}
	for name, prog := range p.coll.Programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("Linux %s could not attach the %s tracing hook. Check that the kernel provides the hook and allows BPF tracing: %w", release, name, err)
		}
		p.links = append(p.links, l)
	}
	if _, err := p.Missed(); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

func checkKernelRelease(release string) error {
	var major, minor int
	if n, _ := fmt.Sscanf(release, "%d.%d", &major, &minor); n == 2 && (major < 5 || major == 5 && minor < 17) {
		return fmt.Errorf("Linux %s is too old. mini-ids needs Linux 5.17 or newer for the BPF helper that reads executable paths", release)
	}
	return nil
}

// Next waits up to d for one event. It returns nil, nil when there was none,
// or when one could not be read; those are counted in Missed.
func (p *Probe) Next(d time.Duration) (any, error) {
	p.reader.SetDeadline(time.Now().Add(d))
	if err := p.reader.ReadInto(&p.rec); err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, nil
		}
		return nil, err
	}
	return p.decodeSample(), nil
}

func (p *Probe) decodeSample() any {
	ev, err := decode(p.rec.RawSample)
	if err != nil {
		p.unreadable++
	}
	return ev
}

// Stop detaches the producers and hands off any remaining records before the
// final counters are read.
func (p *Probe) Stop(consume func(any)) error {
	if err := p.detach(); err != nil {
		return fmt.Errorf("detaching the tracing hooks: %w", err)
	}
	p.reader.SetDeadline(time.Time{})
	if err := p.reader.Flush(); err != nil {
		return err
	}
	for {
		err := p.reader.ReadInto(&p.rec)
		if errors.Is(err, ringbuf.ErrFlushed) {
			return nil
		}
		if err != nil {
			return err
		}
		if ev := p.decodeSample(); ev != nil {
			consume(ev)
		}
	}
}

// Missed is the number of events that happened but could not be shown: the
// buffer was full, the kernel skipped a hook because it was already running on
// that CPU, or the event could not be read.
func (p *Probe) Missed() (uint64, error) {
	var total uint64
	if err := p.coll.Variables["missed"].Get(&total); err != nil {
		return 0, fmt.Errorf("reading the missed counter: %w", err)
	}
	for name, prog := range p.coll.Programs {
		st, err := prog.Stats()
		if err != nil {
			return 0, fmt.Errorf("reading the skip count of %s: %w", name, err)
		}
		total += st.RecursionMisses
	}
	return total + p.unreadable, nil
}

func (p *Probe) detach() error {
	var err error
	for _, l := range p.links {
		err = errors.Join(err, l.Close())
	}
	p.links = nil
	return err
}

func (p *Probe) Close() {
	_ = p.detach()
	if p.reader != nil {
		p.reader.Close()
	}
	if p.coll != nil {
		p.coll.Close()
	}
}
