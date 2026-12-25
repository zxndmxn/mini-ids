// mini-ids says in plain words which programs start, which names they look up
// and where they connect. It watches and reports. It never blocks.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/zxndmxn/mini-ids/internal/engine"
	"github.com/zxndmxn/mini-ids/internal/probe"
)

var version = "v0.1.2"

const usage = `Usage: sudo mini-ids [--all] [--args] [--save FILE] [--no-color]

Shows alerts immediately. Lookups and connections are grouped over five seconds.
It needs root to start, then runs as you. Ctrl+C stops it.

  --all        also show program starts, with repeats grouped.
  --args       also show what programs were given on their command line.
               This can include passwords.
  --save FILE  also write the lines to a new file. Nothing is saved otherwise.
  --no-color   no colour
  --version    print the version

Exit codes: 0 stopped by you, 2 error.
`

func main() { os.Exit(run()) }

func run() int {
	fs := flag.NewFlagSet("mini-ids", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	all := fs.Bool("all", false, "")
	args := fs.Bool("args", false, "")
	save := fs.String("save", "", "")
	noColor := fs.Bool("no-color", false, "")
	showVersion := fs.Bool("version", false, "")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Print(usage)
			return 0
		}
		fmt.Fprintf(os.Stderr, "mini-ids: %v\n\n%s", err, usage)
		return 2
	}
	if *showVersion {
		fmt.Println("mini-ids", version)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "mini-ids: unexpected %q\n\n%s", fs.Arg(0), usage)
		return 2
	}
	if err := watch(*all, *args, *save, !*noColor && colourOK()); err != nil {
		fmt.Fprintln(os.Stderr, "mini-ids:", err)
		return 2
	}
	return 0
}

func watch(all, args bool, save string, colour bool) error {
	if os.Geteuid() != 0 {
		return errors.New("it needs root to load its hooks. Start it with sudo; it gives root up right after")
	}
	uid, gid, err := sudoUser(os.Getenv("SUDO_UID"), os.Getenv("SUDO_GID"))
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(stop)

	p, err := probe.Open(args)
	if err != nil {
		return err
	}
	defer p.Close()
	if err := probe.DropRoot(uid, gid); err != nil {
		return err
	}

	// Opened as you, not as root, and never over an existing file.
	w := &writer{out: os.Stdout, colour: colour}
	if save != "" {
		f, err := os.OpenFile(save, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		w.file = f
	}
	host := newHost()
	fmt.Fprintf(os.Stderr, "Watching. Root is gone: now running as %s with no privileges. Ctrl+C stops.\n", host.User(uint32(uid)))

	v := newView(all, w.line)
	eng := engine.New(host, v.line)
	var seen, told uint64
	nextCheck := time.Now().Add(time.Second)
	for {
		select {
		case <-stop:
			if err := p.Stop(func(ev any) {
				now := time.Now()
				v.tick(now)
				seen++
				eng.Handle(now, ev)
			}); err != nil {
				return fmt.Errorf("finishing capture: %w", err)
			}
			eng.Finish(time.Now())
			v.flush()
			missed, err := p.Missed()
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "\nStopped. %d events seen, %d missed.\n", seen, missed)
			return w.err
		default:
		}
		ev, err := p.Next(50 * time.Millisecond)
		if err != nil {
			return err
		}
		now := time.Now()
		v.tick(now)
		if ev != nil {
			seen++
			eng.Handle(now, ev)
		} else {
			eng.Tick(now)
		}
		if now.After(nextCheck) {
			nextCheck = now.Add(time.Second)
			missed, err := p.Missed()
			if err != nil {
				return err
			}
			if missed > told {
				w.line(engine.Line{Time: now, Text: fmt.Sprintf("NOTE %d events missed so far, so some lines are not here", missed)})
				told = missed
			}
		}
		if w.err != nil {
			return w.err
		}
	}
}

// sudoUser is who to become once the hooks are loaded.
func sudoUser(uid, gid string) (int, int, error) {
	u, err1 := strconv.ParseUint(uid, 10, 31)
	g, err2 := strconv.ParseUint(gid, 10, 31)
	if err1 != nil || err2 != nil || u == 0 || g == 0 {
		return 0, 0, errors.New("start it with sudo from your own account, so it knows who to become after dropping root")
	}
	return int(u), int(g), nil
}

func colourOK() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}

type writer struct {
	out    io.Writer
	file   io.Writer
	colour bool
	err    error
}

func (w *writer) line(l engine.Line) {
	text := l.Text
	if w.colour && l.Alert {
		text = "\x1b[1;31m" + text + "\x1b[0m"
	}
	if _, err := fmt.Fprintf(w.out, "%s  %s\n", l.Time.Format("15:04:05"), text); err != nil && w.err == nil {
		w.err = err
	}
	if w.file != nil {
		if _, err := fmt.Fprintf(w.file, "%s  %s\n", l.Time.Format("2006-01-02 15:04:05"), l.Text); err != nil && w.err == nil {
			w.err = err
		}
	}
}
