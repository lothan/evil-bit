#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <net/if.h>
#include <errno.h>
#include <getopt.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "evil_set.skel.h"
#include "common/evil_bit.h"

#define MAX_IFACES 64

static volatile sig_atomic_t exiting;

static void sig_handler(int sig)
{
	exiting = 1;
}

struct tc_attach {
	int ifindex;
	char name[IF_NAMESIZE];
	struct bpf_tc_hook hook;
	struct bpf_tc_opts opts;
};

static struct tc_attach attachments[MAX_IFACES];
static int num_attached;

static int attach_tc(int prog_fd, int ifindex, const char *name)
{
	if (num_attached >= MAX_IFACES) {
		fprintf(stderr, "Too many interfaces (max %d)\n", MAX_IFACES);
		return -1;
	}

	struct tc_attach *a = &attachments[num_attached];
	a->ifindex = ifindex;
	strncpy(a->name, name, IF_NAMESIZE - 1);
	a->name[IF_NAMESIZE - 1] = '\0';

	memset(&a->hook, 0, sizeof(a->hook));
	a->hook.sz = sizeof(a->hook);
	a->hook.ifindex = ifindex;
	a->hook.attach_point = BPF_TC_EGRESS;

	int err = bpf_tc_hook_create(&a->hook);
	if (err && err != -EEXIST) {
		fprintf(stderr, "  %s: failed to create TC hook: %s\n",
			name, strerror(-err));
		return err;
	}

	memset(&a->opts, 0, sizeof(a->opts));
	a->opts.sz = sizeof(a->opts);
	a->opts.prog_fd = prog_fd;

	err = bpf_tc_attach(&a->hook, &a->opts);
	if (err) {
		fprintf(stderr, "  %s: failed to attach: %s\n",
			name, strerror(-err));
		return err;
	}

	num_attached++;
	printf("  %s (ifindex %d)\n", name, ifindex);
	return 0;
}

static void detach_all(void)
{
	for (int i = 0; i < num_attached; i++) {
		struct tc_attach *a = &attachments[i];

		/* For detach: keep handle/priority from attach, clear the rest */
		a->opts.flags = 0;
		a->opts.prog_fd = 0;
		a->opts.prog_id = 0;

		int err = bpf_tc_detach(&a->hook, &a->opts);
		if (err)
			fprintf(stderr, "  %s: detach failed: %s\n",
				a->name, strerror(-err));
		else
			printf("  %s: detached\n", a->name);
	}
}

static void print_stats(int map_fd, int final)
{
	__u32 key;
	__u64 total = 0, evil = 0;

	key = STAT_KEY_TOTAL;
	bpf_map_lookup_elem(map_fd, &key, &total);
	key = STAT_KEY_EVIL;
	bpf_map_lookup_elem(map_fd, &key, &evil);

	double pct = total > 0 ? (double)evil / total * 100.0 : 0.0;

	if (final)
		printf("[evil-set] %llu total, %llu marked evil (%.1f%%)\n",
			(unsigned long long)total,
			(unsigned long long)evil, pct);
	else
		printf("\r[evil-set] %llu total, %llu marked evil (%.1f%%)    ",
			(unsigned long long)total,
			(unsigned long long)evil, pct);
	fflush(stdout);
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-i interface]\n"
		"\n"
		"Sets the RFC 3514 evil bit on all outbound IPv4 packets.\n"
		"\n"
		"Options:\n"
		"  -i IFACE  Attach to specific interface (default: all non-loopback)\n"
		"  -h        Show this help\n", prog);
}

int main(int argc, char **argv)
{
	const char *iface = NULL;
	int opt;

	while ((opt = getopt(argc, argv, "hi:")) != -1) {
		switch (opt) {
		case 'i':
			iface = optarg;
			break;
		default:
			usage(argv[0]);
			return opt == 'h' ? 0 : 1;
		}
	}

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	struct evil_set_bpf *skel = evil_set_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "Failed to open and load BPF program\n");
		return 1;
	}

	int prog_fd = bpf_program__fd(skel->progs.evil_set);
	int map_fd = bpf_map__fd(skel->maps.stats);

	printf("Attaching evil-set (TC egress):\n");

	if (iface) {
		int ifindex = if_nametoindex(iface);
		if (!ifindex) {
			fprintf(stderr, "Interface %s not found\n", iface);
			evil_set_bpf__destroy(skel);
			return 1;
		}
		if (attach_tc(prog_fd, ifindex, iface)) {
			evil_set_bpf__destroy(skel);
			return 1;
		}
	} else {
		struct if_nameindex *ifs = if_nameindex();
		if (!ifs) {
			perror("if_nameindex");
			evil_set_bpf__destroy(skel);
			return 1;
		}
		for (int i = 0; ifs[i].if_index; i++) {
			if (strcmp(ifs[i].if_name, "lo") == 0)
				continue;
			attach_tc(prog_fd, ifs[i].if_index, ifs[i].if_name);
		}
		if_freenameindex(ifs);
	}

	if (num_attached == 0) {
		fprintf(stderr, "No interfaces attached\n");
		evil_set_bpf__destroy(skel);
		return 1;
	}

	printf("Running... Ctrl+C to stop\n\n");

	while (!exiting) {
		print_stats(map_fd, 0);
		sleep(1);
	}

	printf("\n\nFinal: ");
	print_stats(map_fd, 1);

	printf("\nCleaning up:\n");
	detach_all();
	evil_set_bpf__destroy(skel);
	return 0;
}
