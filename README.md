# mini-ids

**Says in plain words what your programs start, look up and connect to, and speaks up when something looks odd.**

<img src="docs/hero.svg" width="480" alt="A switchboard: curl and browser make ordinary calls, bash and dig light up. The alert says bash connected by itself.">

A foreground Linux watcher built on eBPF. It only watches and reports, and **never blocks traffic**. No telemetry and no network requests of its own, including reverse lookups.

## Try it

A made-up busy minute, replayed from the cloned folder. No root needed:

```
mkdir -p .build/work
GOTMPDIR="$PWD/.build/work" TMPDIR="$PWD/.build/work" CGO_ENABLED=0 go test -v -run '^TestBusyMinute$' .
```

2,828 events become 42 lines. The first three, then the six alerts:

```
12:00:00  curl looked up api.example, got 192.0.2.80 [x5]
12:00:00  curl connected to api.example on port 443 [x10]
12:00:00  browser opened UDP to 198.51.100.20 on port 443 (no name seen) [x10]
12:00:30  ALERT temp-exec: demo ran fixture (from sh), pid 14. It is in a folder anyone can write to: /tmp/fixture
12:00:30  ALERT temp-exec: demo ran fixture (from sh), pid 14. It is in a folder anyone can write to: /tmp/fixture
12:00:30  ALERT no-file-exec: demo ran memory (from sh), pid 15. The program is not a file on disk: it is in memory only, or was deleted.
12:00:30  ALERT pipe-to-shell: curl feeds straight into bash (demo, pid 12). Whatever it downloads runs unread.
12:00:30  ALERT shell-connects: bash (demo, pid 12) connected to likely api.example on port 443. Shells rarely do this themselves.
12:00:30  ALERT odd-dns: dig (demo, pid 13) asked DNS server 192.0.2.53, which this machine is not set to use.
```

## Install

x86-64 Linux 5.17+ with kernel BTF and the BPF tracing hooks [listed below](#what-it-misses), Git, and Go 1.26.12+. No C compiler needed, the eBPF object is embedded.

```
git clone https://github.com/zxndmxn/mini-ids
cd mini-ids
mkdir -p .build/work
GOTMPDIR="$PWD/.build/work" TMPDIR="$PWD/.build/work" CGO_ENABLED=0 go build -trimpath -o .build/mini-ids .
```

This builds v0.1.2. Kernel lockdown and container BPF policies can prevent startup even on a recent kernel.

## Use

Start it with `sudo` from your regular account. It loads its hooks, then gives root up. Ctrl+C stops it.

```
sudo ./.build/mini-ids [--all] [--args] [--save FILE] [--no-color]
```

Alerts show at once. Ordinary lookups and connections are grouped every five seconds. `--all` adds program starts.

**`--args` shows command-line arguments, which can contain secrets.**

Exit `0` stopped by you, `2` error.

## Rules

| Rule | What it reports | Common harmless trigger |
| --- | --- | --- |
| `shell-connects` | A shell itself connects or tries to connect beyond this machine | Bash scripts using `/dev/tcp` |
| `temp-exec` | An executable or script runs from `/tmp`, `/var/tmp` or `/dev/shm` | Installers and test builds |
| `no-file-exec` | A process runs from an in-memory or deleted executable | Tools that run binaries from memory |
| `pipe-to-shell` | A downloader's stdout and a shell's stdin are the same pipe | Installer commands piped to a shell |
| `odd-dns` | A process contacts a public DNS resolver outside the local configuration | `dig` with a custom resolver |

The system resolver and the loopback stub at `127.0.0.53` are exempt from `odd-dns`. The watcher coalesces the stub's upstream reply with the client's lookup when it sees them together.

## What it misses

- **Root can stop or evade the watcher.**
- Capture starts when the watcher loads. It does not see past activity or inspect application payloads.
- DNS over TCP, encrypted DNS, `/etc/hosts` and answers already in an application cache can leave only a destination IP.
- Connection names come from recent DNS replies and can become stale.

<details>
<summary><b>How to read each line, and every limit</b></summary>

- Successful execs come from `sched_process_exec`. TCP outcomes come from
  `inet_sock_set_state`. The watcher ties the outcome back to the program
  that initiated the connection using the socket's cookie.
- UDP lines come from the first successful send to a destination on a socket.
  The same hooks see sends made with or without a prior UDP connect. A UDP
  line indicates a send, with no handshake or confirmation of delivery. Later
  packets on an active socket may produce no new line.
- DNS lines come from plain UDP port 53 replies read by a process.
- A name without a qualifier means this process received that name for the
  IP and the watcher has seen only one candidate name. `likely` means
  another process supplied it or more than one name matches. `no name seen`
  means only the IP was available.
- A browser process may serve many tabs and reuse connections. Container
  labels come from recognizable cgroup IDs, and a rootless container's
  network helper can report the same traffic again.
- The missed counter covers buffer overflow, kernel hook skips, and unreadable
  events.

</details>

<details>
<summary><b>How it gives up root</b></summary>

Loading the hooks needs `CAP_BPF` and `CAP_PERFMON`. After loading, mini-ids drops root and supplementary groups, checks every thread's credentials, and continues as your UID and GID. The pure-Go build lets it set `no_new_privs` on every thread. Ctrl+C detaches the hooks, reads the remaining events, and shows the number of events seen and missed.

</details>

<details>
<summary><b>Grouping, saving and exit codes</b></summary>

The default view shows alerts immediately and groups ordinary connections and DNS lookups into five-second batches. Within a batch, equivalent lines appear once with `[xN]` showing their total count. A batch with 4,096 distinct lines flushes early when another distinct line arrives. `--all` includes plain program starts in the same batches. Alerts and missed-event notices always appear immediately.

`--all --args` includes command arguments in program starts. `--args` can also include arguments in execution alerts.

`--save FILE` writes the same view to a new mode-0600 file owned by your account. By default output goes only to the terminal.

Help, version and normal shutdown exit `0`. Startup or runtime errors exit `2`.

</details>

<details>
<summary><b>Five things to try live, and more example lines</b></summary>

Run these in a second terminal while mini-ids is watching. For a quick offline check, use the loopback `curl` command. With port 1 closed, a refused connection should appear within five seconds. The last command deliberately asks a public DNS server for a public name and needs `dig`.

| Command | What to look for |
| --- | --- |
| `/bin/true` | A short-lived program start when watching with `--all` |
| `curl --noproxy '*' -I https://example.com` | A lookup if the app uses plain UDP DNS, followed by a TCP connection on port 443 |
| `curl --noproxy '*' --connect-timeout 2 http://127.0.0.1:1/` | A refused TCP connection if the local port is closed |
| `bash -c 'exec 3<>/dev/tcp/example.com/443'` | `shell-connects` from Bash itself |
| `dig +time=2 +tries=1 @1.1.1.1 example.com` | `odd-dns` if that resolver is outside your configured DNS servers |

Example output with sample data:

```
20:14:02  curl looked up api.example, got 192.0.2.80
20:14:02  curl connected to api.example on port 443 [x8]
20:14:09  firefox opened UDP to likely www.example.com on port 443
20:14:16  ssh tried to connect to 192.0.2.10 on port 22 (no name seen), refused
20:14:30  python3 in container 4a021b489623 connected to files.example on port 443
20:14:41  curl looked up example.invalid, no such name
20:15:03  ALERT shell-connects: bash (ann, pid 48213) connected to 203.0.113.50 on port 4444 (no name seen). Shells rarely do this themselves.
```

</details>

<details>
<summary><b>Build and test</b></summary>

```
mkdir -p .build/work
GOTMPDIR="$PWD/.build/work" TMPDIR="$PWD/.build/work" CGO_ENABLED=0 go test ./...
```

The tests cover DNS parsing, the output, the five rules, and TCP completions that run in another program's context.

The busy minute includes 1,200 `sudo` starts and 1,200 `stat` starts. It produced 2,539 lines on v0.1.0, 42 lines in the v0.1.1 default view, and 68 lines with `--all`. All six alerts appeared in both versions, including two identical alerts.

| View | Sample lines |
| --- | --- |
| v0.1.0 | `demo ran sudo (from sh)` and `demo ran stat (from sudo)`, over and over |
| v0.1.1 | `curl looked up api.example, got 192.0.2.80 [x5]` and `curl connected to api.example on port 443 [x10]` |

The optional integration test `test/vm/run.sh /path/to/vmlinuz` needs QEMU and static BusyBox on the host. It boots an isolated x86-64 guest with no NIC and checks real eBPF events, privilege drop, and overflow reporting without host root. The temporary execution cases run inside the guest. The full capture test has passed on Ubuntu's 6.14 and 7.0 kernels.

If you change the kernel probe, regenerate its embedded object with `internal/probe/bpf/build.sh` using Podman. The Go code is MIT licensed. The probe is dual-licensed under MIT or GPL-2.0-only for kernel helper access.

</details>

---

Use it only on systems you own or are authorized to test.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
