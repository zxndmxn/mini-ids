package engine

import (
	"net/netip"
	"time"
)

type name struct {
	proc ProcID
	ip   netip.Addr
	name string
	at   time.Time
}

// names remembers which program was given which address for which name.
type names struct {
	byIP  map[netip.Addr][]name
	count int
}

func (n *names) add(x name) {
	if n.byIP == nil || n.count >= 2*maxNames { // full: start again
		n.count = 0
		n.byIP = map[netip.Addr][]name{}
	}
	list := n.byIP[x.ip]
	for i := range list {
		if list[i].proc == x.proc && list[i].name == x.name {
			list = append(list[:i], list[i+1:]...)
			n.count--
			break
		}
	}
	n.byIP[x.ip] = append(list, x) // newest last
	n.count++
}

// find returns the best name for ip. It is sure only when this same process
// looked the name up and got this address, and no other name shares it.
func (n *names) find(now time.Time, p ProcID, ip netip.Addr) (best string, sure bool) {
	var first string
	var mine, ambiguous bool
	for _, x := range n.byIP[ip] {
		if now.Sub(x.at) > nameLife {
			continue
		}
		if first == "" {
			first = x.name
		} else if first != x.name {
			ambiguous = true
		}
		if x.proc == p {
			mine = true
			best = x.name
		} else if !mine {
			best = x.name
		}
	}
	return best, mine && !ambiguous
}

func (n *names) tidy(now time.Time) {
	life := nameLife
	if n.count > maxNames {
		life = nameLife / 12
	}
	n.count = 0
	for ip, list := range n.byIP {
		keep := list[:0]
		for _, x := range list {
			if now.Sub(x.at) <= life {
				keep = append(keep, x)
			}
		}
		if len(keep) == 0 {
			delete(n.byIP, ip)
			continue
		}
		n.byIP[ip] = keep
		n.count += len(keep)
	}
}
