// SPDX-License-Identifier: MIT OR GPL-2.0-only
//
// mini-ids kernel side. It only reads and reports. Nothing here can block or
// change what a program does.
//
// Five hooks:
//   sched_process_exec    a program started
//   inet_sock_set_state   a TCP connection began, and later how it ended
//   udp(v6)_sendmsg       the first UDP packet from a socket to an address
//   skb_consume_udp       a program read a DNS answer (UDP from port 53)

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef int __s32;
typedef long long __s64;
typedef __u16 __be16;
typedef __u32 __be32;
typedef __u32 __wsum;
typedef __u16 __sum16;
typedef _Bool bool;

enum { BPF_MAP_TYPE_LRU_HASH = 9, BPF_MAP_TYPE_RINGBUF = 27 };
enum { BPF_NOEXIST = 1 };

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

// Only the kernel fields used below. The loader looks up the real offsets on
// the running kernel (CO-RE), so these need not match its layout.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
typedef struct { __u32 val; } kuid_t;
struct qstr { const unsigned char *name; };
struct super_block { unsigned long s_magic; };
struct inode { __u16 i_mode; const unsigned int i_nlink; unsigned long i_ino; struct super_block *i_sb; };
struct dentry { struct dentry *d_parent; struct qstr d_name; };
struct vfsmount { struct dentry *mnt_root; };
struct mount { struct mount *mnt_parent; struct dentry *mnt_mountpoint; struct vfsmount mnt; };
struct path { struct vfsmount *mnt; struct dentry *dentry; };
struct file { struct inode *f_inode; struct path f_path; };
struct mm_struct { struct file *exe_file; unsigned long arg_start; unsigned long arg_end; };
struct fs_struct { struct path pwd; };
struct fdtable { unsigned int max_fds; struct file **fd; };
struct files_struct { struct fdtable *fdt; };
struct kernfs_node { struct kernfs_node *__parent; const char *name; };
struct kernfs_node___old { struct kernfs_node *parent; };
struct cgroup { struct kernfs_node *kn; };
struct css_set { struct cgroup *dfl_cgrp; };
struct task_struct {
	struct mm_struct *mm;
	int tgid;
	struct task_struct *real_parent;
	struct task_struct *group_leader;
	__u64 start_boottime;
	char comm[16];
	struct fs_struct *fs;
	struct files_struct *files;
	kuid_t loginuid;
	struct css_set *cgroups;
};
struct linux_binprm { struct file *file; const char *filename; const char *interp; };
struct in6_addr { __u8 b[16]; };
struct sock_common {
	__be32 skc_daddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	struct in6_addr skc_v6_daddr;
};
struct sock { struct sock_common __sk_common; int sk_err; __u16 sk_protocol; };
struct sk_buff {
	unsigned int len;
	unsigned int data_len;
	__u16 transport_header;
	__u16 network_header;
	unsigned char *head;
	unsigned char *data;
};
struct msghdr { void *msg_name; int msg_namelen; };
#pragma clang attribute pop

#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6
#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT 2
#define TCP_CLOSE 7
#define PIPEFS_MAGIC 0x50495045

#define NAME_LEN 64
#define CG_LEVELS 4
#define CG_LEN 96
#define PATH_PARTS 16
#define PATH_HEAD 14
#define PATH_WALK 2100 // PATH_MAX is 4096: no path has more parts
#define TEXT_LEN 256
#define ARGS_LEN 512
#define DNS_LEN 1232

enum { EV_EXEC = 1, EV_TCP_START, EV_TCP_END, EV_UDP_SEND, EV_DNS, EV_DNS_SERVER };

// Who did it. Go reads these structs in internal/probe/decode.go, and a test
// compares the two layouts.
struct proc {
	__u64 start; // boot time of the process; with pid it is never reused
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 loginuid;
	char comm[16];
	char exe[NAME_LEN];
	char parent[NAME_LEN];
	char cgroup[CG_LEVELS][CG_LEN]; // innermost first
};

struct walked {
	__u32 count; // parts in the whole path, which may be more than are kept
	__u32 pad;
	// Parts from the end of the path. The last two slots always hold the two
	// parts nearest the root, so deep nesting cannot hide /tmp.
	char part[PATH_PARTS][NAME_LEN];
};

struct exec_event {
	__u32 type;
	__u32 script;
	struct proc proc;
	__u64 stdin_pipe;
	__u64 stdout_pipe;
	__u32 nlink;
	__u32 args_len;
	char filename[TEXT_LEN];
	struct walked path;
	struct walked cwd;
	char args[ARGS_LEN];
};

struct net_event {
	__u32 type;
	__s32 err;
	struct proc proc;
	__u64 cookie; // this socket's number, never reused
	__u8 addr[16];
	__u16 family;
	__u16 port;
	__u32 connected;
};

struct dns_event {
	__u32 type;
	__u32 len;
	struct proc proc;
	__u8 server[16];
	__u16 family;
	__u16 pad;
	__u32 full_len;
	__u8 data[DNS_LEN];
};

struct dest { __u64 cookie; __u8 addr[16]; __u32 port; __u32 pad; };

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 2 << 20);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct dest);
	__type(value, __u8);
} udp_seen SEC(".maps");

const volatile __u32 want_args = 0;
__u64 missed = 0; // events that found the buffer full or could not be read

// Keep the layouts in the object file for the Go test.
const struct exec_event *unused_exec __attribute__((unused));
const struct net_event *unused_net __attribute__((unused));
const struct dns_event *unused_dns __attribute__((unused));

static __always_inline void *reserve(__u64 size)
{
	void *e = bpf_ringbuf_reserve(&events, size, 0);
	if (!e)
		__sync_fetch_and_add(&missed, 1);
	return e;
}

static __always_inline void exe_name(struct task_struct *t, char *dst)
{
	const unsigned char *name;

	dst[0] = 0;
	name = BPF_CORE_READ(t, mm, exe_file, f_path.dentry, d_name.name);
	if (!name || bpf_probe_read_kernel_str(dst, NAME_LEN, name) <= 1)
		bpf_probe_read_kernel_str(dst, 16, &t->comm);
}

static __always_inline struct kernfs_node *kn_parent(struct kernfs_node *kn)
{
	struct kernfs_node___old *old = (void *)kn;

	if (bpf_core_field_exists(kn->__parent))
		return BPF_CORE_READ(kn, __parent);
	return BPF_CORE_READ(old, parent);
}

static __always_inline void fill_proc(struct proc *p)
{
	struct task_struct *t = (void *)bpf_get_current_task();
	struct task_struct *leader = BPF_CORE_READ(t, group_leader);
	struct task_struct *parent = BPF_CORE_READ(leader, real_parent);
	struct kernfs_node *kn = BPF_CORE_READ(t, cgroups, dfl_cgrp, kn);

	p->start = BPF_CORE_READ(leader, start_boottime);
	p->pid = bpf_get_current_pid_tgid() >> 32;
	p->ppid = BPF_CORE_READ(parent, tgid);
	p->uid = (__u32)bpf_get_current_uid_gid();
	p->loginuid = BPF_CORE_READ(t, loginuid.val);
	p->comm[0] = 0;
	bpf_probe_read_kernel_str(p->comm, sizeof(p->comm), &leader->comm);
	exe_name(t, p->exe);
	exe_name(parent, p->parent);
	for (int i = 0; i < CG_LEVELS; i++) {
		p->cgroup[i][0] = 0;
		if (kn) {
			bpf_probe_read_kernel_str(p->cgroup[i], CG_LEN, BPF_CORE_READ(kn, name));
			kn = kn_parent(kn);
		}
	}
}

struct walk_state {
	struct mount *m;
	struct dentry *d;
	struct walked *out;
};

static long walk_step(__u64 i, struct walk_state *w)
{
	struct dentry *d = w->d, *up;
	struct mount *m = w->m; // a copy: BPF_CORE_READ must see only kernel structs
	__u32 slot, n;

	if (!d)
		return 1;
	if (d == BPF_CORE_READ(m, mnt.mnt_root)) {
		struct mount *above = BPF_CORE_READ(m, mnt_parent);

		if (!above || above == m)
			return 1;
		w->d = BPF_CORE_READ(m, mnt_mountpoint);
		w->m = above;
		return 0;
	}
	// The counter lives in the event, not on the stack. The kernel's checker
	// follows stack values through every round and would give up on this loop.
	n = w->out->count++;
	slot = n < PATH_HEAD ? n : PATH_HEAD + (n & 1);
	slot &= PATH_PARTS - 1;
	bpf_probe_read_kernel_str(w->out->part[slot], NAME_LEN, BPF_CORE_READ(d, d_name.name));
	up = BPF_CORE_READ(d, d_parent);
	w->d = up;
	return up == d;
}

// Follow a file up to the root of its mount tree. This gives the real path,
// however the program was started. bpf_loop needs kernel 5.17.
static __always_inline void walk(struct vfsmount *vfs, struct dentry *d, struct walked *out)
{
	struct walk_state w = {
		.m = (void *)vfs - bpf_core_field_offset(struct mount, mnt),
		.d = d,
		.out = out,
	};

	for (int i = 0; i < PATH_PARTS; i++)
		out->part[i][0] = 0;
	out->count = 0;
	out->pad = 0;
	bpf_loop(PATH_WALK, walk_step, &w, 0);
}

static __always_inline __u64 pipe_of(struct task_struct *t, int fd)
{
	struct file **fds = BPF_CORE_READ(t, files, fdt, fd);
	struct file *f = 0;
	struct inode *ino;

	bpf_probe_read_kernel(&f, sizeof(f), &fds[fd]);
	if (!f)
		return 0;
	ino = BPF_CORE_READ(f, f_inode);
	if (BPF_CORE_READ(ino, i_sb, s_magic) != PIPEFS_MAGIC)
		return 0;
	return BPF_CORE_READ(ino, i_ino);
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	struct exec_event *e = reserve(sizeof(*e));
	const char *filename;
	unsigned long start, len;

	if (!e)
		return 0;
	e->type = EV_EXEC;
	fill_proc(&e->proc);
	filename = BPF_CORE_READ(bprm, filename);
	e->script = BPF_CORE_READ(bprm, interp) != filename;
	e->filename[0] = 0;
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), filename);
	e->nlink = BPF_CORE_READ(bprm, file, f_inode, i_nlink);
	e->stdin_pipe = pipe_of(p, 0);
	e->stdout_pipe = pipe_of(p, 1);
	walk(BPF_CORE_READ(bprm, file, f_path.mnt), BPF_CORE_READ(bprm, file, f_path.dentry), &e->path);
	walk(BPF_CORE_READ(p, fs, pwd.mnt), BPF_CORE_READ(p, fs, pwd.dentry), &e->cwd);
	e->args_len = 0;
	if (want_args) {
		start = BPF_CORE_READ(p, mm, arg_start);
		len = BPF_CORE_READ(p, mm, arg_end) - start;
		if (len > ARGS_LEN)
			len = ARGS_LEN;
		if (bpf_probe_read_user(e->args, len, (void *)start) == 0)
			e->args_len = len;
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// The end of a connection is often handled while an unrelated program is on
// the CPU. So the start event says who, the end event says how it went, and
// the socket's cookie ties them together (internal/engine).
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_tcp, struct sock *sk, int oldstate, int newstate)
{
	struct net_event *e;
	__u16 family;

	if (newstate != TCP_SYN_SENT && oldstate != TCP_SYN_SENT)
		return 0;
	if (BPF_CORE_READ(sk, sk_protocol) != IPPROTO_TCP)
		return 0;
	e = reserve(sizeof(*e));
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type = newstate == TCP_SYN_SENT ? EV_TCP_START : EV_TCP_END;
	e->cookie = bpf_get_socket_cookie(sk);
	e->connected = newstate != TCP_CLOSE;
	e->err = BPF_CORE_READ(sk, sk_err);
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->family = family;
	e->port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (family == AF_INET)
		BPF_CORE_READ_INTO((__u32 *)e->addr, sk, __sk_common.skc_daddr);
	else
		BPF_CORE_READ_INTO((struct in6_addr *)e->addr, sk, __sk_common.skc_v6_daddr);
	fill_proc(&e->proc);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int udp_sent(struct sock *sk, struct dest *to, __u16 family)
{
	struct net_event *e;
	__u8 one = 1;
	bool server = BPF_CORE_READ(sk, __sk_common.skc_num) == 53;

	to->cookie = bpf_get_socket_cookie(sk);
	if (server) { // a DNS server answering: report the socket once, not each client
		__builtin_memset(to->addr, 0, sizeof(to->addr));
		to->port = 0;
	} else if (!to->port) {
		return 0;
	}
	if (bpf_map_update_elem(&udp_seen, to, &one, BPF_NOEXIST))
		return 0;
	e = reserve(sizeof(*e));
	if (!e) {
		bpf_map_delete_elem(&udp_seen, to);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->type = server ? EV_DNS_SERVER : EV_UDP_SEND;
	e->cookie = to->cookie;
	e->connected = 1;
	e->family = family;
	e->port = to->port;
	__builtin_memcpy(e->addr, to->addr, sizeof(e->addr));
	fill_proc(&e->proc);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fexit/udp_sendmsg")
int BPF_PROG(on_udp4, struct sock *sk, struct msghdr *msg, unsigned long len, int ret)
{
	struct { __u16 family; __be16 port; __be32 addr; } sin = {};
	struct dest to = {};
	void *name;

	if (ret < 0)
		return 0;
	name = BPF_CORE_READ(msg, msg_name);
	if (name) {
		bpf_probe_read_kernel(&sin, sizeof(sin), name);
	} else {
		sin.port = BPF_CORE_READ(sk, __sk_common.skc_dport);
		sin.addr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
	}
	to.port = bpf_ntohs(sin.port);
	__builtin_memcpy(to.addr, &sin.addr, 4);
	return udp_sent(sk, &to, AF_INET);
}

SEC("fexit/udpv6_sendmsg")
int BPF_PROG(on_udp6, struct sock *sk, struct msghdr *msg, unsigned long len, int ret)
{
	struct { __u16 family; __be16 port; __u32 flow; __u8 addr[16]; } sin6 = {};
	struct dest to = {};
	void *name;
	__u32 *w = (__u32 *)to.addr;

	if (ret < 0)
		return 0;
	name = BPF_CORE_READ(msg, msg_name);
	if (name) {
		bpf_probe_read_kernel(&sin6, sizeof(sin6), name);
		if (sin6.family != AF_INET6)
			return 0; // IPv4 on an IPv6 socket: udp_sendmsg reports it
		__builtin_memcpy(to.addr, sin6.addr, 16);
	} else {
		sin6.port = BPF_CORE_READ(sk, __sk_common.skc_dport);
		BPF_CORE_READ_INTO((struct in6_addr *)to.addr, sk, __sk_common.skc_v6_daddr);
	}
	if (w[0] == 0 && w[1] == 0 && w[2] == bpf_htonl(0xffff))
		return 0; // same: udp_sendmsg reports it
	to.port = bpf_ntohs(sin6.port);
	return udp_sent(sk, &to, AF_INET6);
}

SEC("fentry/skb_consume_udp")
int BPF_PROG(on_udp_read, struct sock *sk, struct sk_buff *skb, int len)
{
	unsigned char *head = BPF_CORE_READ(skb, head);
	unsigned char *ip = head + BPF_CORE_READ(skb, network_header);
	struct dns_event *e;
	__u32 total, linear;
	__be16 sport = 0;
	__u8 version = 0;

	bpf_probe_read_kernel(&sport, sizeof(sport), head + BPF_CORE_READ(skb, transport_header));
	if (sport != bpf_htons(53))
		return 0;
	e = reserve(sizeof(*e));
	if (!e)
		return 0;
	total = BPF_CORE_READ(skb, len);
	linear = total - BPF_CORE_READ(skb, data_len);
	if (linear > DNS_LEN)
		linear = DNS_LEN;
	e->type = EV_DNS;
	e->full_len = total;
	e->pad = 0;
	e->len = linear;
	if (bpf_probe_read_kernel(e->data, linear, BPF_CORE_READ(skb, data)))
		e->len = 0;
	__builtin_memset(e->server, 0, sizeof(e->server));
	bpf_probe_read_kernel(&version, 1, ip);
	if (version >> 4 == 4) {
		e->family = AF_INET;
		bpf_probe_read_kernel(e->server, 4, ip + 12);
	} else {
		e->family = AF_INET6;
		bpf_probe_read_kernel(e->server, 16, ip + 8);
	}
	fill_proc(&e->proc);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// The kernel lets only GPL-compatible programs read its memory.
char LICENSE[] SEC("license") = "Dual MIT/GPL";
