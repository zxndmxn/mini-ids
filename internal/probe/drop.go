package probe

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// DropRoot becomes uid and gid for good, on every thread, and then checks that
// it worked. If it returns an error the caller must exit.
func DropRoot(uid, gid int) error {
	if uid <= 0 || gid <= 0 {
		return errors.New("refusing to keep running as root")
	}
	// Go applies these four to all threads of the process.
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("dropping groups: %w", err)
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return fmt.Errorf("dropping the root group: %w", err)
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return fmt.Errorf("dropping root: %w", err)
	}
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); errno != 0 {
		return fmt.Errorf("blocking new privileges: %w", errno)
	}
	if err := syscall.Setresuid(0, 0, 0); err == nil {
		return errors.New("root could be taken back")
	}
	return checkDropped(uid, gid)
}

// checkDropped reads back what the kernel says about every thread.
func checkDropped(uid, gid int) error {
	files, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil || len(files) == 0 {
		return errors.New("cannot check that root is gone")
	}
	checked := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue // that thread just ended
		}
		if err != nil {
			return fmt.Errorf("cannot check that root is gone: %w", err)
		}
		if err := statusDropped(string(b), uid, gid); err != nil {
			return err
		}
		checked++
	}
	if checked == 0 {
		return errors.New("cannot check that root is gone")
	}
	return nil
}

func statusDropped(status string, uid, gid int) error {
	four := func(id int) string { return strings.TrimSpace(strings.Repeat(fmt.Sprintf("%d ", id), 4)) }
	want := map[string]string{
		"Uid": four(uid), "Gid": four(gid), "Groups": "", "NoNewPrivs": "1",
		"CapInh": "0000000000000000", "CapPrm": "0000000000000000",
		"CapEff": "0000000000000000", "CapAmb": "0000000000000000",
	}
	for _, line := range strings.Split(status, "\n") {
		key, val, _ := strings.Cut(line, ":")
		if w, ok := want[key]; ok {
			if got := strings.Join(strings.Fields(val), " "); got != w {
				return fmt.Errorf("root is not fully gone: %s is %q, want %q", key, got, w)
			}
			delete(want, key)
		}
	}
	if len(want) > 0 {
		return errors.New("root is not fully gone: the kernel did not report everything")
	}
	return nil
}
