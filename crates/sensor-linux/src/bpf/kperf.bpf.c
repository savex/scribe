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
