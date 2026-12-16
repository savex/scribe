// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/* kperf's fixed probes (kperf spec 4), loaded by name through scribed's probe host in the
 * privileged part; the module reads them without privileges through mmap (no bpf() calls, which
 * kernels before 6.5 refuse to unprivileged callers when unprivileged BPF is disabled).
 *
 * runqlat:        tp_btf/sched_wakeup, sched_wakeup_new and sched_switch time each task from
 *                 wakeup (or preemption) to running, into a log2 histogram per CPU (`runq_hist`,
 *                 mmapable array). `targ_tgid` limits it to one process (scribed's own threads).
 * tcp_retransmit: tp_btf/tcp_retransmit_skb writes the socket's addresses to the `retransmits`
 *                 ring buffer for every segment sent again (data and SYN); `retrans_lost` counts
 *                 records the full ring buffer couldn't take, per CPU.
 * skb_drop:       tp_btf/kfree_skb counts dropped packets per drop reason into a per-CPU array
 *                 (`skb_drops`, mmapable). `skb_drop` reads the reason argument (5.17+); kernels
 *                 before it get `skb_drop_any`, which counts every drop as unknown. Normal frees
 *                 go through consume_skb and aren't seen.
 *
 * No atomic instructions: each CPU writes only its own entries (kernel 5.8 refuses the atomics
 * clang emits for -mcpu=v3).
 *
 * syscalls:       tp_btf/sys_enter counts calls per system call number and per program; sys_exit
 *                 counts calls that returned an error (`syscall_counts`, `syscall_comms`).
 * opens:          tracepoint/syscalls/sys_exit_open, openat, openat2 count opens, failed opens and
 *                 opens per program (`open_counts`, `open_comms`); each attaches where it exists.
 * block_io:       tp_btf/block_rq_issue and block_rq_complete time each request and count its
 *                 size into log2 histograms (`block_hist`; `block_start` keeps issue times).
 *                 `block_issue_old` reads the request from the second argument (before 5.11).
 * proc_events:    tp_btf/sched_process_exec, sched_process_fork and signal_generate count
 *                 programs started (and by name), forks and signals per number.
 *
 * Per-CPU maps of step 10 have one entry per possible CPU, sized when loaded.
 *
 * Each probe's programs are loaded alone (autoload), so only what a module asked for runs.
 * Kernel types come with CO-RE relocations, as in scribe.bpf.c. */

#include <stdbool.h>
#include <linux/bpf.h>
#include <linux/types.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "kperf.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif
#define TASK_RUNNING 0

/* ---- kernel types, relocated by name (only the fields used here) ---- */

struct task_struct {
	int pid;
	int tgid;
} __attribute__((preserve_access_index));

/* The task state field was renamed in 5.14. */
struct task_struct___new {
	unsigned int __state;
} __attribute__((preserve_access_index));

struct task_struct___old {
	long state;
} __attribute__((preserve_access_index));

struct sock_common {
	union {
		struct {
			__be32 skc_daddr;
			__be32 skc_rcv_saddr;
		};
	};
	union {
		struct {
			__be16 skc_dport;
			__u16 skc_num;
		};
	};
	unsigned short skc_family;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct sk_buff;
struct pt_regs;

/* ---- runqlat ---- */

const volatile __u32 targ_tgid = 0;

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, KPERF_MAX_CPUS);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, struct kperf_runq_hist);
} runq_hist SEC(".maps");

/* Thread id → when it became runnable (ns). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u32);
	__type(value, __u64);
} runq_start SEC(".maps");

static __always_inline int enqueue(int tgid, int pid)
{
	if (!pid || (targ_tgid && (__u32)tgid != targ_tgid))
		return 0;
	__u32 key = pid;
	__u64 ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&runq_start, &key, &ts, BPF_ANY);
	return 0;
}

static __always_inline __u32 log2_u64(__u64 v)
{
	__u32 r = 0;
	#pragma unroll
	for (int i = 5; i >= 0; i--) {
		__u32 shift = 1U << i;
		if (v >> shift) {
			v >>= shift;
			r += shift;
		}
	}
	return r;
}

static __always_inline long task_state(struct task_struct *t)
{
	if (bpf_core_field_exists(struct task_struct___new, __state))
		return BPF_CORE_READ((struct task_struct___new *)t, __state);
	return BPF_CORE_READ((struct task_struct___old *)t, state);
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(runq_wakeup, struct task_struct *p)
{
	return enqueue(p->tgid, p->pid);
}

SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(runq_wakeup_new, struct task_struct *p)
{
	return enqueue(p->tgid, p->pid);
}

SEC("tp_btf/sched_switch")
int BPF_PROG(runq_switch, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	/* A preempted task is runnable again from now. */
	if (task_state(prev) == TASK_RUNNING)
		enqueue(prev->tgid, prev->pid);

	__u32 key = next->pid;
	__u64 *start = bpf_map_lookup_elem(&runq_start, &key);
	if (!start)
		return 0;
	__u64 now = bpf_ktime_get_ns();
	__u64 us = now > *start ? (now - *start) / 1000 : 0;
	bpf_map_delete_elem(&runq_start, &key);

	__u32 cpu = bpf_get_smp_processor_id();
	if (cpu >= KPERF_MAX_CPUS)
		return 0;
	struct kperf_runq_hist *hist = bpf_map_lookup_elem(&runq_hist, &cpu);
	if (!hist)
		return 0;
	__u32 slot = log2_u64(us);
	if (slot >= KPERF_RUNQ_SLOTS)
		slot = KPERF_RUNQ_SLOTS - 1;
	/* This CPU's own histogram, and tracepoint programs don't nest on a CPU: no atomic needed
	 * (kernel 5.8's verifier refuses the atomic instructions clang emits for -mcpu=v3). */
	hist->slots[slot] += 1;
	return 0;
}

/* ---- tcp_retransmit ---- */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1024 * 1024);
} retransmits SEC(".maps");

/* Records the full ring buffer couldn't take, one counter per CPU (summed by scribed). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, KPERF_MAX_CPUS);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, __u64);
} retrans_lost SEC(".maps");

SEC("tp_btf/tcp_retransmit_skb")
int BPF_PROG(tcp_retransmit, const struct sock *sk, const struct sk_buff *skb)
{
	struct kperf_retransmit r = {};
	r.family = BPF_CORE_READ(sk, __sk_common.skc_family);
	r.sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	r.dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
	if (r.family == AF_INET) {
		__be32 s = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__be32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(r.saddr, &s, 4);
		__builtin_memcpy(r.daddr, &d, 4);
	} else if (r.family == AF_INET6) {
		BPF_CORE_READ_INTO(&r.saddr, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(&r.daddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	} else {
		return 0;
	}
	if (bpf_ringbuf_output(&retransmits, &r, sizeof(r), 0)) {
		__u32 cpu = bpf_get_smp_processor_id();
		__u64 *lost = bpf_map_lookup_elem(&retrans_lost, &cpu);
		if (lost)
			*lost += 1;
	}
	return 0;
}

/* ---- skb_drop ---- */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, KPERF_MAX_CPUS);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, struct kperf_drops);
} skb_drops SEC(".maps");

static __always_inline int count_drop(__u32 slot)
{
	__u32 cpu = bpf_get_smp_processor_id();
	if (cpu >= KPERF_MAX_CPUS)
		return 0;
	struct kperf_drops *drops = bpf_map_lookup_elem(&skb_drops, &cpu);
	if (!drops)
		return 0;
	if (slot >= KPERF_DROP_SLOTS)
		slot = KPERF_DROP_UNKNOWN;
	/* This CPU's own array: no atomic needed (see runqlat). */
	drops->reasons[slot] += 1;
	return 0;
}

SEC("tp_btf/kfree_skb")
int BPF_PROG(skb_drop, struct sk_buff *skb, void *location, int reason)
{
	__u32 slot = reason;
	if (slot >= KPERF_DROP_OTHER)
		slot = KPERF_DROP_OTHER;
	return count_drop(slot);
}

SEC("tp_btf/kfree_skb")
int BPF_PROG(skb_drop_any, struct sk_buff *skb, void *location)
{
	return count_drop(KPERF_DROP_UNKNOWN);
}

/* ---- step 10: shared per-program table ---- */

/* FNV-1a over the 16 bytes of a program name. */
static __always_inline __u32 comm_hash(const char *comm)
{
	__u32 h = 2166136261U;
	#pragma unroll
	for (int i = 0; i < KPERF_COMM_LEN; i++) {
		h ^= (__u8)comm[i];
		h *= 16777619U;
	}
	return h;
}

static __always_inline bool comm_equal(const char *a, const char *b)
{
	#pragma unroll
	for (int i = 0; i < KPERF_COMM_LEN; i++) {
		if (a[i] != b[i])
			return false;
	}
	return true;
}

/* Counts the current task's program name in this CPU's table of `map`. Only this CPU writes its
 * table (see runqlat), so a slot is claimed by writing the name and then counted. */
static __always_inline void count_comm(void *map)
{
	__u32 cpu = bpf_get_smp_processor_id();
	struct kperf_comms *t = bpf_map_lookup_elem(map, &cpu);
	if (!t)
		return;
	char comm[KPERF_COMM_LEN] = {};
	bpf_get_current_comm(comm, sizeof(comm));
	__u32 h = comm_hash(comm);
	#pragma unroll
	for (int i = 0; i < KPERF_COMM_PROBES; i++) {
		__u32 at = (h + i) & (KPERF_COMM_SLOTS - 1);
		struct kperf_comm_slot *slot = &t->slots[at];
		if (slot->comm[0] == 0) {
			__builtin_memcpy(slot->comm, comm, KPERF_COMM_LEN);
			slot->count += 1;
			return;
		}
		if (comm_equal(slot->comm, comm)) {
			slot->count += 1;
			return;
		}
	}
	t->other += 1;
}

/* `v & (n - 1)` for a power of two `n`, kept even where clang can prove `v < n` already: it would
 * drop the mask and index with the unbounded original register, which the verifier refuses
 * ("R0 unbounded memory access"; seen with Ubuntu's clang on CI, 2026-12-16). */
static __always_inline __u32 bounded(__u32 v, __u32 n)
{
	asm volatile("" : "+r"(v));
	return v & (n - 1);
}

/* min(v, n - 1) for n <= 32, in a form the 5.8 and 5.15 verifiers follow: without the masked
 * bound they refused the clamped index ("math between map_value pointer and register with
 * unbounded min value", Sensor tests 49901532758). */
static __always_inline __u32 clamped(__u32 v, __u32 n)
{
	v = v > 31 ? 31 : v;
	v = bounded(v, 32);
	return v < n ? v : n - 1;
}

static __always_inline void *this_cpu(void *map)
{
	__u32 cpu = bpf_get_smp_processor_id();
	return bpf_map_lookup_elem(map, &cpu);
}

/* ---- syscalls ---- */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, struct kperf_syscalls);
} syscall_counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, struct kperf_comms);
} syscall_comms SEC(".maps");

SEC("tp_btf/sys_enter")
int BPF_PROG(syscall_enter, struct pt_regs *regs, long id)
{
	struct kperf_syscalls *c = this_cpu(&syscall_counts);
	if (!c)
		return 0;
	__u32 slot = id < 0 || id >= KPERF_SYSCALL_OTHER ? KPERF_SYSCALL_OTHER : (__u32)id;
	c->calls[bounded(slot, KPERF_SYSCALL_SLOTS)] += 1;
	count_comm(&syscall_comms);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(syscall_exit, struct pt_regs *regs, long ret)
{
	if (ret >= 0 || ret < -4095)
		return 0;
	struct kperf_syscalls *c = this_cpu(&syscall_counts);
	if (c)
		c->errors += 1;
	return 0;
}

/* ---- opens ---- */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, struct kperf_opens);
} open_counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, struct kperf_comms);
} open_comms SEC(".maps");

/* The syscalls:sys_exit_* tracepoints' record: the common header, the number, the return. */
struct sys_exit_record {
	__u64 common;
	int nr;
	long ret;
};

static __always_inline int count_open(struct sys_exit_record *ctx)
{
	struct kperf_opens *c = this_cpu(&open_counts);
	if (!c)
		return 0;
	c->opens += 1;
	if (ctx->ret < 0)
		c->errors += 1;
	count_comm(&open_comms);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_openat")
int open_exit_openat(struct sys_exit_record *ctx)
{
	return count_open(ctx);
}

/* Not on arm64 (no open(2) there). */
SEC("tracepoint/syscalls/sys_exit_open")
int open_exit_open(struct sys_exit_record *ctx)
{
	return count_open(ctx);
}

/* 5.6 and later. */
SEC("tracepoint/syscalls/sys_exit_openat2")
int open_exit_openat2(struct sys_exit_record *ctx)
{
	return count_open(ctx);
}

/* ---- block_io ---- */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, struct kperf_block);
} block_hist SEC(".maps");

/* Request → when it was issued (ns); requests never completed age out. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64);
	__type(value, __u64);
} block_start SEC(".maps");

static __always_inline int block_started(__u64 rq)
{
	__u64 ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&block_start, &rq, &ts, BPF_ANY);
	return 0;
}

/* 5.11 dropped the queue argument, (q, rq) became (rq): scribed loads the one for its kernel. */
SEC("tp_btf/block_rq_issue")
int block_issue(__u64 *ctx)
{
	return block_started(ctx[0]);
}

SEC("tp_btf/block_rq_issue")
int block_issue_old(__u64 *ctx)
{
	return block_started(ctx[1]);
}

SEC("tp_btf/block_rq_complete")
int block_complete(__u64 *ctx)
{
	/* (rq, error, nr_bytes) */
	__u64 rq = ctx[0];
	__u32 bytes = (__u32)ctx[2];
	__u64 *start = bpf_map_lookup_elem(&block_start, &rq);
	if (!start)
		return 0;
	__u64 now = bpf_ktime_get_ns();
	__u64 us = now > *start ? (now - *start) / 1000 : 0;
	bpf_map_delete_elem(&block_start, &rq);
	struct kperf_block *b = this_cpu(&block_hist);
	if (!b)
		return 0;
	b->latency[clamped(log2_u64(us), KPERF_BLOCK_SLOTS)] += 1;
	b->size[clamped(log2_u64(bytes >> 10), KPERF_BLOCK_SLOTS)] += 1;
	return 0;
}

/* ---- proc_events ---- */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, struct kperf_procs);
} proc_counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, struct kperf_comms);
} exec_comms SEC(".maps");

/* The new program's name is already set when the tracepoint fires. */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(proc_exec)
{
	struct kperf_procs *c = this_cpu(&proc_counts);
	if (!c)
		return 0;
	c->execs += 1;
	count_comm(&exec_comms);
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(proc_fork)
{
	struct kperf_procs *c = this_cpu(&proc_counts);
	if (c)
		c->forks += 1;
	return 0;
}

SEC("tp_btf/signal_generate")
int BPF_PROG(proc_signal, int sig)
{
	struct kperf_procs *c = this_cpu(&proc_counts);
	if (!c)
		return 0;
	__u32 slot = sig > 0 && sig < KPERF_SIGNALS ? (__u32)sig : 0;
	c->signals[bounded(slot, KPERF_SIGNALS)] += 1;
	return 0;
}
