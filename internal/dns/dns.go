// Package dns reads the parts of a DNS answer that mini-ids reports. The bytes
// come from the network, so every length is checked.
package dns

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"unicode"
)

const (
	TypeA     = 1
	TypeCNAME = 5
	TypePTR   = 12
	TypeTXT   = 16
	TypeAAAA  = 28
	TypeHTTPS = 65

	RcodeOK       = 0
	RcodeNXDomain = 3
)

// Answer is one DNS response.
type Answer struct {
	Name  string // the name that was asked for, lower case, no final dot
	Type  uint16
	Rcode int
	Addrs []netip.Addr
}

var (
	errShort     = errors.New("DNS message ends too early")
	errNotAnswer = errors.New("not a DNS answer")
	errName      = errors.New("bad DNS name")
)

// Parse reads a response with one question. A message cut short after the
// question still gives the name and the addresses that did fit.
func Parse(b []byte) (Answer, error) {
	var a Answer
	if len(b) < 12 {
		return a, errShort
	}
	flags := binary.BigEndian.Uint16(b[2:])
	if flags&0x8000 == 0 || binary.BigEndian.Uint16(b[4:]) != 1 {
		return a, errNotAnswer
	}
	a.Rcode = int(flags & 0xf)
	name, off, err := readName(b, 12)
	if err != nil {
		return a, err
	}
	if off+4 > len(b) {
		return a, errShort
	}
	a.Name = name
	a.Type = binary.BigEndian.Uint16(b[off:])
	off += 4
	for n := binary.BigEndian.Uint16(b[6:]); n > 0; n-- {
		_, next, err := readName(b, off)
		if err != nil || next+10 > len(b) {
			break
		}
		typ := binary.BigEndian.Uint16(b[next:])
		size := int(binary.BigEndian.Uint16(b[next+8:]))
		data := next + 10
		if data+size > len(b) {
			break
		}
		if typ == TypeA && size == 4 || typ == TypeAAAA && size == 16 {
			ip, _ := netip.AddrFromSlice(b[data : data+size])
			a.Addrs = append(a.Addrs, ip.Unmap())
		}
		off = data + size
	}
	return a, nil
}

// readName returns the name at off and the offset just after it.
func readName(b []byte, off int) (string, int, error) {
	var sb strings.Builder
	end := -1
	for jumps := 0; ; {
		if off >= len(b) {
			return "", 0, errShort
		}
		n := int(b[off])
		switch {
		case n == 0:
			if end < 0 {
				end = off + 1
			}
			if sb.Len() == 0 {
				return ".", end, nil
			}
			return sb.String(), end, nil
		case n&0xc0 == 0xc0:
			if off+2 > len(b) {
				return "", 0, errShort
			}
			if end < 0 {
				end = off + 2
			}
			if jumps++; jumps > 20 {
				return "", 0, errName
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
		case n&0xc0 != 0:
			return "", 0, errName
		default:
			if off+1+n > len(b) {
				return "", 0, errShort
			}
			if sb.Len()+n > 255 {
				return "", 0, errName
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.WriteString(strings.ToLower(Clean(string(b[off+1 : off+1+n]))))
			off += 1 + n
		}
	}
}

// Clean replaces anything that could move the cursor, colour the terminal or
// hide text. Names of programs and hosts are chosen by strangers.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}
