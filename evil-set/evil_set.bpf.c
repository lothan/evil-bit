#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "common/evil_bit.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, STAT_ENTRIES);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_EXCLUDED_PORTS);
	__type(key, __u32);
	__type(value, __u8);
} excluded_ports SEC(".maps");

/* First 4 bytes of TCP/UDP headers share the same layout */
struct port_hdr {
	__be16 source;
	__be16 dest;
};

SEC("tc")
int evil_set(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_OK;

	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return TC_ACT_OK;

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return TC_ACT_OK;

	/* Count total IPv4 packets */
	__u32 key = STAT_KEY_TOTAL;
	__u64 *val = bpf_map_lookup_elem(&stats, &key);
	if (val)
		__sync_fetch_and_add(val, 1);

	/* Check port exclusions for TCP/UDP */
	if (ip->protocol == IPPROTO_TCP || ip->protocol == IPPROTO_UDP) {
		struct port_hdr *ports = (void *)ip + (ip->ihl * 4);
		if ((void *)(ports + 1) > data_end)
			return TC_ACT_OK;

		__u32 port = bpf_ntohs(ports->source);
		if (bpf_map_lookup_elem(&excluded_ports, &port))
			return TC_ACT_OK;
		port = bpf_ntohs(ports->dest);
		if (bpf_map_lookup_elem(&excluded_ports, &port))
			return TC_ACT_OK;
	}

	/* Check if evil bit is already set */
	__u16 old_frag = ip->frag_off;
	__u16 new_frag = old_frag | bpf_htons(EVIL_BIT);

	if (old_frag == new_frag)
		return TC_ACT_OK;

	/* Incrementally update the IP header checksum */
	bpf_l3_csum_replace(skb,
		ETH_HLEN + __builtin_offsetof(struct iphdr, check),
		old_frag, new_frag, 2);

	/* Write the new frag_off with evil bit set */
	bpf_skb_store_bytes(skb,
		ETH_HLEN + __builtin_offsetof(struct iphdr, frag_off),
		&new_frag, sizeof(new_frag), 0);

	/* Count packets marked evil */
	key = STAT_KEY_EVIL;
	val = bpf_map_lookup_elem(&stats, &key);
	if (val)
		__sync_fetch_and_add(val, 1);

	return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
