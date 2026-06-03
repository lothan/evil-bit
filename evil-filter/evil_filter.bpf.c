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

SEC("xdp")
int evil_filter(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;

	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return XDP_PASS;

	/* Count total IPv4 packets */
	__u32 key = STAT_KEY_TOTAL;
	__u64 *val = bpf_map_lookup_elem(&stats, &key);
	if (val)
		__sync_fetch_and_add(val, 1);

	/* Drop packets with the evil bit set */
	if (ip->frag_off & bpf_htons(EVIL_BIT)) {
		key = STAT_KEY_EVIL;
		val = bpf_map_lookup_elem(&stats, &key);
		if (val)
			__sync_fetch_and_add(val, 1);
		return XDP_DROP;
	}

	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
