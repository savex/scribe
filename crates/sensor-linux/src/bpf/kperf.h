/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Layouts the kperf probes share with scribed (kperf spec 4). Mirrored by
 * crates/sensor-linux/src/probes.rs: change both together. Integers in host byte order, addresses
 * and the remote port in network order. */
#ifndef KPERF_H
#define KPERF_H

/* runqlat: slot k counts wakeup-to-run times in [2^k, 2^(k+1)) microseconds (slot 0: below 2),
 * the last slot also everything longer. One histogram per CPU, indexed by CPU number. */
#define KPERF_RUNQ_SLOTS 27
#define KPERF_MAX_CPUS 512

struct kperf_runq_hist {
	__u64 slots[KPERF_RUNQ_SLOTS];
}; /* 216 bytes */

/* tcp_retransmit: one record per retransmitted segment. */
struct kperf_retransmit {
	__u16 family;   /* AF_INET (2) or AF_INET6 (10) */
	__u16 sport;    /* host order */
	__u16 dport;    /* network order */
	__u16 pad;
	__u8 saddr[16]; /* IPv4 in the first 4 bytes */
	__u8 daddr[16];
}; /* 40 bytes */

/* skb_drop: packets the kernel dropped, per drop reason (5.17+), one array per CPU. Reasons at or
 * past KPERF_DROP_OTHER count there; kernels without reasons count everything in
 * KPERF_DROP_UNKNOWN. */
#define KPERF_DROP_SLOTS 256
#define KPERF_DROP_OTHER 254
#define KPERF_DROP_UNKNOWN 255

struct kperf_drops {
	__u64 reasons[KPERF_DROP_SLOTS];
}; /* 2048 bytes */

/* Step 10. The maps below have one entry per possible CPU (sized when loaded). */

/* Per-program counts: a CPU's table of program names (comm) and their counts. A name takes the
 * first free slot of KPERF_COMM_PROBES tried from its hash and keeps it while the probe is open;
 * names that find none count in `other`. */
#define KPERF_COMM_LEN 16
#define KPERF_COMM_SLOTS 256
#define KPERF_COMM_PROBES 4

struct kperf_comm_slot {
	char comm[KPERF_COMM_LEN];
	__u64 count;
}; /* 24 bytes */

struct kperf_comms {
	struct kperf_comm_slot slots[KPERF_COMM_SLOTS];
	__u64 other;
}; /* 6152 bytes */

/* syscalls: calls per system call number (numbers at or past KPERF_SYSCALL_OTHER count there)
 * and calls that returned an error. */
#define KPERF_SYSCALL_SLOTS 512
#define KPERF_SYSCALL_OTHER 511

struct kperf_syscalls {
	__u64 calls[KPERF_SYSCALL_SLOTS];
	__u64 errors;
}; /* 4104 bytes */

/* opens: open, openat and openat2 returns, and those that failed. */
struct kperf_opens {
	__u64 opens;
	__u64 errors;
}; /* 16 bytes */

/* block_io: time from issue to completion, slot k counting [2^k, 2^(k+1)) microseconds as
 * runqlat; size of the completed part, slot k counting [2^k, 2^(k+1)) KiB (slot 0: below 2). */
#define KPERF_BLOCK_SLOTS 27

struct kperf_block {
	__u64 latency[KPERF_BLOCK_SLOTS];
	__u64 size[KPERF_BLOCK_SLOTS];
}; /* 432 bytes */

/* proc_events: programs started, processes forked, signals generated per number (1..63; 0 takes
 * the rest). */
#define KPERF_SIGNALS 64

struct kperf_procs {
	__u64 execs;
	__u64 forks;
	__u64 signals[KPERF_SIGNALS];
}; /* 528 bytes */

#endif
