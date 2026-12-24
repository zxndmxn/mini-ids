package main

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/zxndmxn/mini-ids/internal/engine"
)

func TestSudoUser(t *testing.T) {
	if u, g, err := sudoUser("1000", "1001"); u != 1000 || g != 1001 || err != nil {
		t.Fatal(u, g, err)
	}
	for _, bad := range [][2]string{{"", ""}, {"0", "0"}, {"1000", "0"}, {"0", "1000"}, {"-1", "5"}, {"x", "1"}, {"4294967295", "1000"}} {
		if _, _, err := sudoUser(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestNameservers(t *testing.T) {
	got := nameservers("# nameserver 1.1.1.1\nnameserver 127.0.0.53\nsearch x\nnameserver fe80::1%eth0\nnameserver junk\nnameserver\n")
	if len(got) != 2 || got[0].String() != "127.0.0.53" || got[1].String() != "fe80::1" {
		t.Fatal(got)
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriter(t *testing.T) {
	var out, file bytes.Buffer
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.Local)
	w := &writer{out: &out, file: &file, colour: true}
	w.line(engine.Line{Time: at, Alert: true, Text: "ALERT x"})
	if out.String() != "03:04:05  \x1b[1;31mALERT x\x1b[0m\n" || file.String() != "2030-01-02 03:04:05  ALERT x\n" {
		t.Fatalf("%q %q", out.String(), file.String())
	}
	w = &writer{out: &out, file: broken{}}
	w.line(engine.Line{Time: at, Text: "x"})
	if w.err == nil {
		t.Fatal("a failed save went unnoticed")
	}
}
