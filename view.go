package main

import (
	"fmt"
	"time"

	"github.com/zxndmxn/mini-ids/internal/engine"
)

const (
	foldWindow = 5 * time.Second
	maxGroups  = 4096
)

type summary struct {
	line  engine.Line
	count int
}

// view batches ordinary lines in arrival order. Alerts and status messages
// go straight through to both the terminal and the optional save file.
type view struct {
	all      bool
	out      func(engine.Line)
	now      time.Time
	deadline time.Time
	index    map[engine.Line]int
	groups   []summary
}

func newView(all bool, out func(engine.Line)) *view {
	return &view{all: all, out: out, index: make(map[engine.Line]int)}
}

func (v *view) tick(now time.Time) {
	v.now = now
	if len(v.groups) > 0 && !now.Before(v.deadline) {
		v.flush()
	}
}

func (v *view) line(l engine.Line) {
	if l.Alert || l.Kind == 0 {
		v.out(l)
		return
	}
	if l.Kind == engine.ProgramStart && !v.all {
		return
	}
	key := l
	key.Time = time.Time{}
	if i, ok := v.index[key]; ok {
		v.groups[i].count++
		return
	}
	if len(v.groups) == maxGroups {
		v.flush()
	}
	if len(v.groups) == 0 {
		v.deadline = v.now.Add(foldWindow)
	}
	v.index[key] = len(v.groups)
	v.groups = append(v.groups, summary{line: l, count: 1})
}

func (v *view) flush() {
	for _, group := range v.groups {
		l := group.line
		if group.count > 1 {
			l.Text = fmt.Sprintf("%s [x%d]", l.Text, group.count)
		}
		v.out(l)
	}
	clear(v.groups)
	v.groups = v.groups[:0]
	clear(v.index)
}
