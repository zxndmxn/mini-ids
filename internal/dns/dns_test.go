package dns

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestParseKeepsOnlyAddressesForTheQuestion(t *testing.T) {
	alias := []byte("\x05alias\x00")
	address := rr(TypeA, 192, 0, 2, 10)
	unrelated := append([]byte("\x05other\x00"), address[2:]...)
	canonical := append(append([]byte{}, alias...), address[2:]...)
	a, err := Parse(msg(0, TypeA, unrelated, canonical, rr(TypeCNAME, alias...)))
	if err != nil || len(a.Addrs) != 1 || a.Addrs[0].String() != "192.0.2.10" {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestParseHostileInput(t *testing.T) {
	for _, b := range [][]byte{
		bytes.Repeat([]byte{0xff}, 1<<20),
		append([]byte{0xef, 0xbb, 0xbf}, msg(0, TypeA)...),
	} {
		if _, err := Parse(b); err == nil {
			t.Fatal("accepted a non-DNS packet")
		}
	}
}

func msg(rcode byte, typ uint16, answers ...[]byte) []byte {
	b := []byte{0, 1, 0x81, 0x80 | rcode, 0, 1, 0, byte(len(answers)), 0, 0, 0, 0}
	b = append(b, "\x06GitHub\x03com\x00"...)
	b = binary.BigEndian.AppendUint16(b, typ)
	b = append(b, 0, 1)
	for _, a := range answers {
		b = append(b, a...)
	}
	return b
}

func rr(typ byte, data ...byte) []byte {
	return append([]byte{0xc0, 12, 0, typ, 0, 1, 0, 0, 0, 60, 0, byte(len(data))}, data...)
}

func TestParse(t *testing.T) {
	a, err := Parse(msg(0, TypeA, rr(TypeCNAME, 0xc0, 12), rr(TypeA, 140, 82, 112, 3), rr(TypeA, 140, 82, 112, 4)))
	if err != nil || a.Name != "github.com" || len(a.Addrs) != 2 || a.Addrs[0].String() != "140.82.112.3" {
		t.Fatalf("%+v %v", a, err)
	}
	a, err = Parse(msg(RcodeNXDomain, TypeAAAA))
	if err != nil || a.Rcode != RcodeNXDomain || a.Type != TypeAAAA || len(a.Addrs) != 0 {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestParseBroken(t *testing.T) {
	whole := msg(0, TypeA, rr(TypeA, 1, 2, 3, 4))
	for i := range whole { // cut anywhere: no panic, and no address
		if a, _ := Parse(whole[:i]); len(a.Addrs) != 0 {
			t.Fatalf("cut at %d gave %v", i, a.Addrs)
		}
	}
	query := msg(0, TypeA)
	query[2] = 0x01
	loop := append([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, 0xc0, 12, 0, 1, 0, 1)
	for name, b := range map[string][]byte{"empty": nil, "a question": query, "name loop": loop} {
		if _, err := Parse(b); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestNamesCannotTouchTheTerminal(t *testing.T) {
	b := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}
	b = append(b, "\x08a\x1b[31m\nb\x03com\x00\x00\x01\x00\x01"...)
	a, err := Parse(b)
	if err != nil || a.Name != "a?[31m?b.com" {
		t.Fatalf("%q %v", a.Name, err)
	}
	if got := Clean("a\u202eb\xffc é"); got != "a?b?c é" {
		t.Fatalf("%q", got)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(msg(0, TypeA, rr(TypeA, 1, 2, 3, 4)))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, _ := Parse(b)
		if a.Name != Clean(a.Name) || len(a.Name) > 1100 {
			t.Fatalf("bad name %q", a.Name)
		}
	})
}
