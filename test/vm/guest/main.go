//go:build linux

// The init program of the test VM (see ../run.sh). It is also copied under
// other names there, to play the programs that mini-ids watches.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	if os.Getpid() == 1 {
		err := scenario()
		if err != nil {
			fmt.Println("GUEST FAIL:", err)
		} else {
			fmt.Println("GUEST PASS")
		}
		syscall.Sync()
		syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
		return
	}
	if err := play(filepath.Base(os.Args[0]), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, os.Args[0], err)
		os.Exit(1)
	}
}

// play acts as one of the watched programs.
func play(name string, args []string) error {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	res := &net.Resolver{PreferGo: true}
	switch name {
	case "upstream": // DNS server on every address of the test network
		return serveDNS(args[0], func(q []byte) []byte { return answer(q) })
	case "stub": // the local helper: asks upstream for each question
		return serveDNS("127.0.0.53:53", func(q []byte) []byte {
			c, err := net.Dial("udp", "10.9.9.9:53")
			if err != nil {
				return nil
			}
			defer c.Close()
			c.Write(q)
			c.SetDeadline(time.Now().Add(time.Second))
			b := make([]byte, 1500)
			n, _ := c.Read(b)
			return b[:n]
		})
	case "listener":
		l, err := net.Listen("tcp", args[0])
		if err != nil {
			return err
		}
		for {
			c, err := l.Accept()
			if err != nil {
				return err
			}
			c.Close()
		}
	case "curl": // look a name up and connect to it
		dialer.Resolver = res
		c, err := dialer.Dial("tcp", args[0])
		if err == nil {
			c.Close()
		}
	case "quic":
		c, err := net.Dial("udp", args[0])
		if err != nil {
			return err
		}
		for range 3 {
			c.Write([]byte("x"))
		}
	case "quicany": // UDP without connecting first
		c, err := net.ListenPacket("udp", ":0")
		if err != nil {
			return err
		}
		to, _ := net.ResolveUDPAddr("udp", args[0])
		_, err = c.WriteTo([]byte("x"), to)
		return err
	case "dig": // ask a server of its own choice
		res.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "udp", args[0])
		}
		res.LookupHost(context.Background(), args[1])
	case "memory": // run a program that is not a file
		b, err := os.ReadFile("/bin/true")
		if err != nil {
			return err
		}
		fd, err := unix.MemfdCreate("ghost", 0)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), "ghost")
		f.Write(b)
		return syscall.Exec(fmt.Sprintf("/proc/self/fd/%d", fd), []string{"true"}, nil)
	case "burn": // keep a CPU busy
		for {
		}
	case "flood":
		for i := 0; i < 30000; i++ {
			c, err := net.Dial("udp", fmt.Sprintf("203.0.113.9:%d", 1000+i))
			if err == nil {
				c.Write([]byte("x"))
				c.Close()
			}
		}
	}
	return nil
}

func serveDNS(addr string, reply func([]byte) []byte) error {
	c, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	b := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(b)
		if err != nil {
			return err
		}
		if r := reply(append([]byte{}, b[:n]...)); r != nil {
			c.WriteTo(r, from)
		}
	}
}

// answer returns fixture addresses and NXDOMAIN for names in .invalid.
func answer(q []byte) []byte {
	if len(q) < 17 {
		return nil
	}
	end := 12
	for end < len(q) && q[end] != 0 {
		end += int(q[end]) + 1
	}
	end += 5
	if end > len(q) {
		return nil
	}
	r := append([]byte{}, q[:end]...)
	r[2], r[3] = 0x81, 0x80
	copy(r[6:12], make([]byte, 6))
	if bytes.Contains(q[:end], []byte("\x07invalid")) {
		r[3] |= 3
	} else if q[end-3] == 1 {
		r[7] = 1
		last := byte(50)
		if bytes.Contains(q[:end], []byte("\x03two\x07example")) {
			last = 52
		}
		r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, last)
	}
	return r
}

func must(err error, what string) {
	if err != nil {
		fmt.Println("GUEST FAIL:", what, err)
		syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	}
}

func do(dir string, argv ...string) {
	c := exec.Command(argv[0], argv[1:]...)
	c.Dir, c.Stdout, c.Stderr = dir, os.Stdout, os.Stderr
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	if err := c.Run(); err != nil {
		fmt.Println("  (", strings.Join(argv, " "), "->", err, ")")
	}
	time.Sleep(300 * time.Millisecond)
}

func spawn(uid uint32, argv ...string) *exec.Cmd {
	c := exec.Command(argv[0], argv[1:]...)
	c.Stderr = os.Stdout
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	must(c.Start(), argv[0])
	return c
}

type capture struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (c *capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.Write(p)
}

func (c *capture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.String()
}

func scenario() error {
	os.Setenv("PATH", "/bin")
	must(unix.Mount("proc", "/proc", "proc", 0, ""), "proc")
	must(unix.Mount("sys", "/sys", "sysfs", 0, ""), "sys")
	unix.Mount("dev", "/dev", "devtmpfs", 0, "")
	must(unix.Mount("tmp", "/tmp", "tmpfs", 0, "mode=1777"), "tmp")
	os.WriteFile("/etc/passwd", []byte("root:x:0:0::/:/bin/sh\nann:x:1000:1000::/:/bin/sh\nsystemd-resolve:x:990:990::/:/bin/sh\n"), 0o644)
	os.WriteFile("/etc/resolv.conf", []byte("nameserver 127.0.0.53\n"), 0o644)
	must(os.Mkdir("/home/ann", 0o700), "watcher's home")
	must(os.Chown("/home/ann", 1000, 1000), "watcher's home ownership")
	for _, n := range []string{"upstream", "stub", "listener", "curl", "quic", "quicany", "dig", "memory", "burn", "flood"} {
		must(copyFile("/init", "/bin/"+n), n)
	}
	must(copyFile("/init", "/tmp/quic"), "tmp")
	must(copyFile("/bin/busybox", "/bin/true"), "true")
	os.WriteFile("/tmp/x.sh", []byte("#!/bin/bash\n:\n"), 0o755)
	os.Symlink("/bin/busybox", "/bin/ip")
	// Every address in these ranges answers here, without being "this machine".
	for _, a := range []string{"link set lo up", "route add local 203.0.113.0/24 dev lo", "route add local 8.8.8.0/24 dev lo", "route add local 10.9.9.0/24 dev lo"} {
		out, err := exec.Command("/bin/ip", strings.Fields(a)...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip %s: %v %s", a, err, out)
		}
	}
	// Handle loopback packets on other CPUs, as a real network card would, and
	// keep those CPUs busy with another program.
	os.WriteFile("/sys/class/net/lo/queues/rx-0/rps_cpus", []byte("f"), 0)
	os.WriteFile("/proc/sys/net/core/rps_sock_flow_entries", []byte("0"), 0)
	spawn(0, "/bin/upstream", "10.9.9.9:53")
	spawn(0, "/bin/upstream", "8.8.8.8:53")
	spawn(0, "/bin/stub")
	spawn(0, "/bin/listener", "[::]:443")
	for range 4 {
		spawn(0, "/bin/burn")
	}
	time.Sleep(500 * time.Millisecond)

	var out, errs capture
	const saved = "/home/ann/events.log"
	ids := exec.Command("/bin/mini-ids", "--save", saved)
	ids.Env = append(os.Environ(), "SUDO_UID=1000", "SUDO_GID=1000")
	ids.Stdout, ids.Stderr = &out, &errs
	fmt.Println("GUEST START", func() string { b, _ := os.ReadFile("/proc/version"); return string(b) }())
	began := time.Now()
	must(ids.Start(), "mini-ids")
	for i := 0; !strings.Contains(errs.String(), "Watching"); i++ {
		if i > 150 || strings.Contains(errs.String(), "mini-ids:") {
			return fmt.Errorf("mini-ids did not start: %s", errs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Println("loaded in", time.Since(began).Round(time.Millisecond))
	if err := isDropped(ids.Process.Pid); err != nil {
		return err
	}
	for range 20 {
		do("/", "/bin/curl", "one.example:443")
	}
	do("/", "/bin/curl", "nope.invalid:443")
	do("/", "/bin/curl", "203.0.113.51:444") // refused
	do("/", "/bin/quic", "203.0.113.60:443")
	do("/", "/bin/quicany", "203.0.113.61:443")
	do("/", "/bin/quic", "[::1]:443")
	do("/", "/bin/curl", "[::1]:443")
	do("/", "/bin/dig", "8.8.8.8:53", "two.example")
	do("/tmp", "./quic", "203.0.113.62:443")
	do("/tmp", "./x.sh")
	do("/", "/bin/memory")
	do("/", "/bin/bash", "-c", "exec 3<>/dev/tcp/203.0.113.50/443")
	do("/", "/bin/bash", "-c", "/bin/curl one.example:443 | /bin/bash; /bin/true")
	time.Sleep(6 * time.Second) // flush the last ordinary batch before flooding
	normal := out.String()
	fmt.Print(normal)

	// Stop reading: the buffer must fill, and the count must say so.
	ids.Process.Signal(syscall.SIGSTOP)
	do("/", "/bin/flood")
	ids.Process.Signal(syscall.SIGCONT)
	time.Sleep(2 * time.Second)
	ids.Process.Signal(os.Interrupt)
	err := ids.Wait()
	fmt.Println(errs.String())
	if err != nil {
		return err
	}
	info, err := os.Stat(saved)
	if err != nil {
		return err
	}
	if s := info.Sys().(*syscall.Stat_t); s.Uid != 1000 || s.Gid != 1000 || info.Mode().Perm() != 0o600 {
		return fmt.Errorf("unexpected save file credentials: uid=%d gid=%d mode=%o", s.Uid, s.Gid, info.Mode().Perm())
	}
	log, err := os.ReadFile(saved)
	if err != nil {
		return err
	}
	if !bytes.Contains(log, []byte("curl connected to one.example on port 443 [x")) || bytes.Contains(log, []byte("ann ran curl")) {
		return errors.New("save file is missing folded connections or contains plain starts")
	}
	return check(normal, out.String(), errs.String())
}

func isDropped(pid int) error {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/status", pid))
	if len(tasks) == 0 {
		return errors.New("no mini-ids threads to check")
	}
	want := regexp.MustCompile(`(?s)Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n.*CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n.*NoNewPrivs:\t1\n`)
	for _, t := range tasks {
		b, err := os.ReadFile(t)
		if err != nil {
			continue
		}
		if !want.Match(b) {
			return fmt.Errorf("a thread kept privileges:\n%s", b)
		}
	}
	fmt.Printf("root is gone in all %d threads\n", len(tasks))
	return nil
}

func check(normal, all, errs string) error {
	var bad []string
	for want, count := range map[string]int{
		"  ann ran curl (from init)":                                                  0,
		"  curl looked up one.example, got 203.0.113.50":                              21,
		"  curl connected to one.example on port 443":                                 21,
		"  curl looked up nope.invalid, no such name":                                 1,
		"  curl tried to connect to 203.0.113.51 on port 444 (no name seen), refused": 1,
		"  quic opened UDP to 203.0.113.60 on port 443 (no name seen)":                1,
		"  quic opened UDP to this machine on port 443":                               1,
		"  curl connected to this machine on port 443":                                1,
		"  quicany opened UDP to 203.0.113.61 on port 443 (no name seen)":             1,
		"  dig looked up two.example, got 203.0.113.52":                               1,
		"ALERT odd-dns: dig (ann, pid ":                                               1,
		"ALERT temp-exec: ann ran quic (from init)":                                   1,
		"ALERT temp-exec: ann ran x.sh, a script (from init)":                         1,
		"ALERT no-file-exec: ":                                                        1,
		"ALERT shell-connects: bash (ann, pid ":                                       1,
		"ALERT pipe-to-shell: curl feeds straight into bash (ann, pid ":               1,
		"ALERT ":          6,
		"stub looked up":  0,
		"burn":            0,
		"unknown program": 0,
		"swapper":         0,
	} {
		if got := countEvents(normal, want); got != count {
			bad = append(bad, fmt.Sprintf("%q: %d times, want %d", want, got, count))
		}
	}
	m := regexp.MustCompile(`(\d+) events seen, (\d+) missed`).FindStringSubmatch(errs)
	if m == nil || m[2] == "0" || !strings.Contains(strings.TrimPrefix(all, normal), "events missed so far") {
		bad = append(bad, "the flood was not counted as missed: "+errs)
	}
	if len(bad) > 0 {
		return errors.New(strings.Join(bad, "\n  "))
	}
	return nil
}

var folded = regexp.MustCompile(` \[x(\d+)\]$`)

func countEvents(output, want string) int {
	count := 0
	for line := range strings.SplitSeq(output, "\n") {
		if strings.Contains(line, want) {
			if match := folded.FindStringSubmatch(line); match != nil {
				n, _ := strconv.Atoi(match[1])
				count += n
			} else {
				count++
			}
		}
	}
	return count
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o755)
}
