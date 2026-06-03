#ifndef __EVIL_BIT_H
#define __EVIL_BIT_H

/*
 * RFC 3514 - The Security Flag in the IPv4 Header
 *
 * The evil bit is the high-order bit of the IP fragment offset field —
 * the reserved flag (bit 0) in the 3-bit flags field at byte offset 6
 * of the IPv4 header.
 *
 * As a 16-bit host value over frag_off: 0x8000
 * Use with bpf_htons() in BPF programs for network byte order comparison.
 */
#define EVIL_BIT 0x8000

/* BPF map keys for stats */
#define STAT_KEY_TOTAL 0
#define STAT_KEY_EVIL  1
#define STAT_ENTRIES   2

/* Constants not provided by vmlinux.h */
#define ETH_P_IP      0x0800
#define ETH_HLEN      14
#define TC_ACT_OK     0
#define XDP_DROP      1
#define XDP_PASS      2
#define IPPROTO_TCP   6
#define IPPROTO_UDP   17

#define MAX_EXCLUDED_PORTS 64

#endif /* __EVIL_BIT_H */
