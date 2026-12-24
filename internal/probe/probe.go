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
	"github.com/cilium/ebpf/rlimit"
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
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	if withArgs {
		if err := spec.Variables["want_args"].Set(uint32(1)); err != nil {
			return nil, err
		}
	}
	_ = rlimit.RemoveMemlock() // only matters before kernel 5.11
	p := &Probe{}
	if p.coll, err = ebpf.NewCollection(spec); err != nil {
		return nil, fmt.Errorf("loading into the kernel: %w", err)
	}
	if p.reader, err = ringbuf.NewReader(p.coll.Maps["events"]); err != nil {
		p.Close()
		return nil, err
	}
	for name, prog := range p.coll.Programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("attaching %s: %w", name, err)
		}
		p.links = append(p.links, l)
	}
	if _, err := p.Missed(); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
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
	ev, err := decode(p.rec.RawSample)
	if err != nil {
		p.unreadable++
		return nil, nil
	}
	return ev, nil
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

func (p *Probe) Close() {
	for _, l := range p.links {
		l.Close()
	}
	if p.reader != nil {
		p.reader.Close()
	}
	if p.coll != nil {
		p.coll.Close()
	}
}
