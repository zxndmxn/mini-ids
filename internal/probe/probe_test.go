package probe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/zxndmxn/mini-ids/internal/engine"
)

func TestKernelRelease(t *testing.T) {
	for _, version := range []string{"4.19.0", "5.15.0-generic", "5.16.20"} {
		if err := checkKernelRelease(version); err == nil || !strings.Contains(err.Error(), "needs Linux 5.17 or newer") {
			t.Errorf("%s: %v", version, err)
		}
	}
	for _, version := range []string{"5.17.0", "6.14.0-generic", "7.0.0-generic"} {
		if err := checkKernelRelease(version); err != nil {
			t.Errorf("%s: %v", version, err)
		}
	}
}

// The C and Go sides must agree on every byte.
func TestLayout(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"on_exec", "on_tcp", "on_udp4", "on_udp6", "on_udp_read"} {
		if p := spec.Programs[name]; p == nil {
			t.Errorf("no program %s", name)
		} else if p.License != "Dual MIT/GPL" {
			t.Errorf("%s license %q", name, p.License)
		}
	}
	for name, mirror := range map[string]any{
		"proc": rawProc{}, "walked": rawWalked{}, "exec_event": rawExec{}, "net_event": rawNet{}, "dns_event": rawDNS{},
	} {
		var s *btf.Struct
		if err := spec.Types.TypeByName(name, &s); err != nil {
			t.Errorf("%s: %v (rebuild with bpf/build.sh)", name, err)
			continue
		}
		if got := binary.Size(mirror); got != int(s.Size) {
			t.Errorf("%s: Go reads %d bytes, C writes %d", name, got, s.Size)
		}
	}
}

func TestDecode(t *testing.T) {
	r := rawNet{Type: evTCPStart, Cookie: 7, Family: afInet, Port: 443, Addr: [16]byte{1, 2, 3, 4}}
	copy(r.Proc.Exe[:], "cu\x1brl")
	copy(r.Proc.Cgroup[1][:], "libpod-"+strings.Repeat("3f", 32)+".scope")
	b, _ := binary.Append(nil, binary.NativeEndian, r)
	ev, err := decode(b)
	got, ok := ev.(engine.TCPStart)
	if err != nil || !ok || got.Dest.String() != "1.2.3.4:443" || got.Cookie != 7 || got.Proc.Exe != "cu?rl" || got.Proc.Container != "3f3f3f3f3f3f" {
		t.Fatalf("%+v %v", ev, err)
	}
	for _, bad := range [][]byte{nil, {1}, {99, 0, 0, 0}, b[:40]} {
		if _, err := decode(bad); err == nil {
			t.Errorf("%d bytes accepted", len(bad))
		}
	}
	d := rawDNS{Type: evDNS, Len: 9999}
	b, _ = binary.Append(nil, binary.NativeEndian, d)
	if _, err := decode(b); err == nil {
		t.Error("too long a length accepted")
	}
}

// As the kernel side stores it: leaf first, the last two slots shared.
func walked(parts ...string) (w rawWalked) {
	for i := range parts {
		slot := i
		if i >= pathHead {
			slot = pathHead + i&1
		}
		clear(w.Part[slot][:])
		copy(w.Part[slot][:], parts[len(parts)-1-i])
	}
	w.Count = uint32(len(parts))
	return w
}

func TestPath(t *testing.T) {
	for n := 1; n <= 40; n++ {
		parts := []string{"dev", "shm"}
		for i := 2; i < n; i++ {
			parts = append(parts, fmt.Sprint(i))
		}
		w := walked(parts[:n]...)
		got, want := w.path(), "/"+strings.Join(parts[:n], "/")
		if n <= pathParts && got != want {
			t.Errorf("%d parts: %s, want %s", n, got, want)
		}
		if n > pathParts && (!strings.HasPrefix(got, "/dev/shm/…/") || !strings.HasSuffix(got, "/"+parts[n-1])) {
			t.Errorf("%d parts: %s", n, got)
		}
	}
}

func TestContainerID(t *testing.T) {
	id := strings.Repeat("ab", 32)
	for cg, want := range map[string]string{
		"libpod-" + id + ".scope": "abababababab", "docker-" + id + ".scope": "abababababab", id: "abababababab",
		"libpod-payload-" + id: "abababababab", "libpod-conmon-" + id + ".scope": "", "user.slice": "", "": "",
	} {
		if got := containerID(cg); got != want {
			t.Errorf("%s: %q", cg, got)
		}
	}
}

func TestStatusDropped(t *testing.T) {
	good := "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t \nNoNewPrivs:\t1\n" +
		"CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n"
	if err := statusDropped(good, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{"Uid:\t1000\t1000\t1000", "Uid:\t1000\t1000\t0"}, {"Gid:\t1000", "Gid:\t0"}, {"Groups:\t ", "Groups:\t0"},
		{"NoNewPrivs:\t1", "NoNewPrivs:\t0"}, {"CapPrm:\t0000000000000000", "CapPrm:\t0000004000000000"}, {"CapEff:\t0000000000000000\n", ""},
	} {
		bad := strings.Replace(good, change[0], change[1], 1)
		if bad == good || statusDropped(bad, 1000, 1000) == nil {
			t.Errorf("accepted %q", change[1])
		}
	}
	if DropRoot(0, 0) == nil {
		t.Error("agreed to stay root")
	}
}

// Every kernel field the hooks read must exist on the running kernel. This
// needs no root: the kernel publishes its type information.
func TestFieldsExistOnThisKernel(t *testing.T) {
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skip("no kernel type information:", err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		t.Fatal(err)
	}
	for name, prog := range spec.Programs {
		var relos []*btf.CORERelocation
		for i := range prog.Instructions {
			if r := btf.CORERelocationMetadata(&prog.Instructions[i]); r != nil {
				relos = append(relos, r)
			}
		}
		fixups, err := btf.CORERelocate(relos, []*btf.Spec{kernel}, prog.ByteOrder, func(btf.Type) (btf.TypeID, error) { return 1, nil })
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i, f := range fixups {
			// Older kernels call this field parent, newer ones __parent. The code
			// checks which one is there.
			if strings.Contains(relos[i].String(), "kernfs_node") {
				continue
			}
			if strings.Contains(f.String(), "poison") {
				t.Errorf("%s: %v is not on this kernel", name, relos[i])
			}
		}
	}
}
