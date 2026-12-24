package main

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zxndmxn/mini-ids/internal/engine"
)

func TestBusyMinute(t *testing.T) {
	var raw, normal, all []engine.Line
	collect := func(lines *[]engine.Line) func(engine.Line) {
		return func(l engine.Line) { *lines = append(*lines, l) }
	}
	standard := newView(false, collect(&normal))
	showAll := newView(true, collect(&all))
	eng := engine.New(replayHost(), func(l engine.Line) {
		raw = append(raw, l)
		standard.line(l)
		showAll.line(l)
	})
	events := 0
	end := busyMinute(func(now time.Time, ev any) {
		standard.tick(now)
		showAll.tick(now)
		if ev == nil {
			eng.Tick(now)
			return
		}
		events++
		eng.Handle(now, ev)
	})
	eng.Finish(end)
	standard.flush()
	showAll.flush()

	alert := func(l engine.Line) bool { return l.Alert }
	filter := func(lines []engine.Line) []engine.Line {
		return slices.DeleteFunc(slices.Clone(lines), func(l engine.Line) bool { return !alert(l) })
	}
	wantAlerts := filter(raw)
	if len(wantAlerts) != 6 || !reflect.DeepEqual(wantAlerts, filter(normal)) || !reflect.DeepEqual(wantAlerts, filter(all)) {
		t.Fatal("alert text, count, or order changed")
	}
	for _, rule := range []string{"shell-connects", "temp-exec", "no-file-exec", "pipe-to-shell", "odd-dns"} {
		if !slices.ContainsFunc(wantAlerts, func(l engine.Line) bool { return strings.HasPrefix(l.Text, "ALERT "+rule+":") }) {
			t.Errorf("replay missed %s", rule)
		}
	}
	if slices.ContainsFunc(normal, func(l engine.Line) bool { return l.Kind == engine.ProgramStart }) {
		t.Fatal("plain start leaked into default view")
	}
	for _, want := range []string{
		"curl looked up api.example, got 192.0.2.80 [x5]",
		"curl connected to api.example on port 443 [x10]",
		"browser opened UDP to 198.51.100.20 on port 443 (no name seen) [x10]",
	} {
		if !slices.ContainsFunc(normal, func(l engine.Line) bool { return l.Text == want }) {
			t.Errorf("did not fold %q", want)
		}
	}
	if !slices.ContainsFunc(all, func(l engine.Line) bool { return l.Text == "demo ran stat (from sudo) [x100]" }) {
		t.Fatal("--all did not show folded starts")
	}
	t.Logf("60 seconds, %d input events, %d raw lines, %d default lines, %d --all lines, %d alerts in every view",
		events, len(raw), len(normal), len(all), len(wantAlerts))
	t.Logf("Unfolded first lines:\n%s", preview(raw, 4))
	t.Logf("Default first lines and all alerts:\n%s\n%s", preview(normal, 3), preview(wantAlerts, len(wantAlerts)))
}

func preview(lines []engine.Line, n int) string {
	var b strings.Builder
	for _, l := range lines[:n] {
		fmt.Fprintf(&b, "%s  %s\n", l.Time.Format("15:04:05"), l.Text)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func TestViewPreservesDistinctDestinationsAndFlushes(t *testing.T) {
	var lines []engine.Line
	v := newView(false, func(l engine.Line) { lines = append(lines, l) })
	at := time.Unix(1, 0)
	v.tick(at)
	first := engine.Line{Time: at, Kind: engine.Connection, Text: "app connected to this machine on port 443",
		Destination: netip.MustParseAddrPort("127.0.0.1:443")}
	second := first
	second.Destination = netip.MustParseAddrPort("127.0.0.2:443")
	v.line(first)
	v.line(first)
	v.line(second)
	alert := engine.Line{Time: at, Alert: true, Text: "ALERT temp-exec: fixture"}
	v.line(alert)
	v.line(alert)
	v.tick(at.Add(foldWindow - time.Millisecond))
	if !reflect.DeepEqual(lines, []engine.Line{alert, alert}) {
		t.Fatalf("alerts must bypass the batch immediately: %v", lines)
	}
	v.tick(at.Add(foldWindow))
	if len(lines) != 4 || lines[2].Text != first.Text+" [x2]" || lines[3] != second {
		t.Fatalf("different destinations merged or batch did not expire: %v", lines)
	}
	v.line(first)
	v.flush()
	if len(lines) != 5 || lines[4] != first {
		t.Fatalf("last batch was not flushed: %v", lines)
	}
}
