# mini-ids

mini-ids is a foreground Linux CLI that says which programs start, which DNS
names they look up, and where they connect. It only watches and reports. It
never blocks traffic. Start it with `sudo` from your regular account.

## Build and run v0.1.2

You need Git, Go 1.26.12 or newer, and x86-64 Linux. The build embeds the eBPF
object and needs no C compiler. The runtime needs Linux 5.17 or newer with
kernel BTF and the BPF tracing hooks listed below. The full capture test has
passed on Ubuntu's 6.14 and 7.0 kernels. Kernel lockdown and container BPF
policies can prevent startup even on a recent kernel.

```sh
git clone https://github.com/zxndmxn/mini-ids.git
cd mini-ids
mkdir -p .build/work && GOTMPDIR="$PWD/.build/work" TMPDIR="$PWD/.build/work" CGO_ENABLED=0 go build -trimpath -o .build/mini-ids . && sudo ./.build/mini-ids
```

Start with `sudo` from your regular account. Loading the hooks needs
`CAP_BPF` and `CAP_PERFMON`. After loading, mini-ids drops root and supplementary
groups, checks every thread's credentials, and continues as your UID and GID.
The pure-Go build lets it set `no_new_privs` on every thread. Press Ctrl+C to
detach the hooks, read the remaining events, and see the number of events seen
and missed. Help, version, and normal shutdown exit with code 0. Startup or
runtime errors exit with code 2.

The default view shows alerts immediately and groups ordinary connections and
DNS lookups into five-second batches. Within a batch, equivalent lines appear
once with `[xN]` showing their total count. A batch with 4,096 distinct lines
flushes early when another distinct line arrives. Use `--all` to include plain
program starts in the same batches. Alerts and missed-event notices always
appear immediately.

Use `--all --args` to include command arguments in program starts. `--args`
can also include arguments in execution alerts. Arguments can contain secrets.
Use `--save FILE` to write the same view to a new mode-0600 file owned by your
account. By default output goes only to the terminal. mini-ids sends no telemetry
and makes no network requests, including reverse lookups.

### Five things to try

Run these in a second terminal while mini-ids is watching. For a quick offline
check, use the loopback `curl` command. With port 1 closed, a refused
connection should appear within five seconds. The last command deliberately
asks a public DNS server for a public name and needs `dig`.

| Command | What to look for |
| --- | --- |
| `/bin/true` | A short-lived program start when watching with `--all` |
| `curl --noproxy '*' -I https://example.com` | A lookup if the app uses plain UDP DNS, followed by a TCP connection on port 443 |
| `curl --noproxy '*' --connect-timeout 2 http://127.0.0.1:1/` | A refused TCP connection if the local port is closed |
| `bash -c 'exec 3<>/dev/tcp/example.com/443'` | `shell-connects` from Bash itself |
| `dig +time=2 +tries=1 @1.1.1.1 example.com` | `odd-dns` if that resolver is outside your configured DNS servers |

Example output with sample data:

```text
20:14:02  curl looked up github.com, got 140.82.112.3
20:14:02  curl connected to github.com on port 443 [x8]
20:14:09  firefox opened UDP to likely www.example.com on port 443
20:14:16  ssh tried to connect to 192.0.2.10 on port 22 (no name seen), refused
20:14:30  python3 in container 4a021b489623 connected to pypi.org on port 443
20:14:41  curl looked up example.invalid, no such name
20:15:03  ALERT shell-connects: bash (ann, pid 48213) connected to 203.0.113.50 on port 4444 (no name seen). Shells rarely do this themselves.
```

## Rules

| Rule | What it reports | Common benign trigger |
| --- | --- | --- |
| `shell-connects` | A shell itself connects or tries to connect beyond this machine | Bash scripts using `/dev/tcp` |
| `temp-exec` | An executable or script runs from `/tmp`, `/var/tmp` or `/dev/shm` | Installers and test builds |
| `no-file-exec` | A process runs from an in-memory or deleted executable | Tools that run binaries from memory |
| `pipe-to-shell` | A downloader's stdout and a shell's stdin are the same pipe | Installer commands piped to a shell |
| `odd-dns` | A process contacts a public DNS resolver outside the local configuration | `dig` with a custom resolver |

The system resolver and the loopback stub at `127.0.0.53` are exempt from
`odd-dns`. The watcher coalesces the stub's upstream reply with the client's
lookup when it sees them together.

## What it sees and misses

- Successful execs come from `sched_process_exec`. TCP outcomes come from
  `inet_sock_set_state`. The watcher ties the outcome back to the program
  that initiated the connection using the socket's cookie.
- UDP lines come from the first successful send to a destination on a socket.
  The same hooks see sends made with or without a prior UDP connect. A UDP
  line indicates a send, with no handshake or confirmation of delivery. Later
  packets on an active socket may produce no new line.
- DNS lines come from plain UDP port 53 replies read by a process. DNS over
  TCP, encrypted DNS, `/etc/hosts`, and answers already in an application
  cache can leave only a destination IP.
- A name without a qualifier means this process received that name for the
  IP and the watcher has seen only one candidate name. `likely` means
  another process supplied it or more than one name matches. `no name seen`
  means only the IP was available.
- A browser process may serve many tabs and reuse connections. Container
  labels come from recognizable cgroup IDs, and a rootless container's
  network helper can report the same traffic again.
- Capture starts when the watcher loads. The missed counter covers buffer
  overflow, kernel hook skips, and unreadable events. Root can stop or evade
  the watcher.
- The watcher does not inspect application payloads or see past activity.
  Connection names come from recent DNS replies and can become stale.

## Tests

```sh
mkdir -p .build/work
GOTMPDIR="$PWD/.build/work" TMPDIR="$PWD/.build/work" CGO_ENABLED=0 go test ./...
```

Replay a synthetic busy minute with `go test -v -run '^TestBusyMinute$' .`
using the same environment as above. The fixture includes 2,828 events,
including 1,200 `sudo` starts and 1,200 `stat` starts. It produced 2,539 lines
on v0.1.0, 42 lines in the v0.1.1 default view, and 68 lines with `--all`.
All six alerts appeared in both versions, including two identical alerts.

| View | Sample lines |
| --- | --- |
| v0.1.0 | `demo ran sudo (from sh)` and `demo ran stat (from sudo)`, over and over |
| v0.1.1 | `curl looked up api.example, got 192.0.2.80 [x5]` and `curl connected to api.example on port 443 [x10]` |

The tests cover DNS parsing, the output, the five rules, and TCP completions
that run in another program's context. The optional integration test
`test/vm/run.sh /path/to/vmlinuz` needs QEMU and static BusyBox on the host.
It boots an isolated x86-64 guest with no NIC and checks real eBPF events,
privilege drop, and overflow reporting without host root. The temporary
execution cases run inside the guest.

If you change the kernel probe, regenerate its embedded object with
`internal/probe/bpf/build.sh` using Podman. The Go code is MIT licensed. The
probe is dual-licensed under MIT or GPL-2.0-only for kernel helper access.
