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

#endif
