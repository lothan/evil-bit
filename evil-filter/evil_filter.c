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
#include "evil_filter.skel.h"
#include "common/evil_bit.h"

#define MAX_IFACES 64

enum mode { MODE_RUN, MODE_INSTALL, MODE_UNINSTALL };

static volatile sig_atomic_t exiting;

static void sig_handler(int sig)
{
	exiting = 1;
}

struct xdp_attach {
	int ifindex;
	char name[IF_NAMESIZE];
};

static struct xdp_attach attachments[MAX_IFACES];
static int num_attached;

static int attach_xdp(int prog_fd, int ifindex, const char *name)
{
	if (num_attached >= MAX_IFACES) {
		fprintf(stderr, "Too many interfaces (max %d)\n", MAX_IFACES);
		return -1;
	}

	int err = bpf_xdp_attach(ifindex, prog_fd, 0, NULL);
	if (err) {
		fprintf(stderr, "  %s: failed to attach XDP: %s\n",
			name, strerror(-err));
		return err;
	}

	struct xdp_attach *a = &attachments[num_attached];
	a->ifindex = ifindex;
	strncpy(a->name, name, IF_NAMESIZE - 1);
	a->name[IF_NAMESIZE - 1] = '\0';
	num_attached++;

	printf("  %s (ifindex %d)\n", name, ifindex);
	return 0;
}

static void detach_all(void)
{
	for (int i = 0; i < num_attached; i++) {
		struct xdp_attach *a = &attachments[i];
		int err = bpf_xdp_detach(a->ifindex, 0, NULL);
		if (err)
			fprintf(stderr, "  %s: detach failed: %s\n",
				a->name, strerror(-err));
		else
			printf("  %s: detached\n", a->name);
	}
}

static int uninstall_xdp(const char *iface)
{
	printf("Uninstalling evil-filter (XDP):\n");

	if (iface) {
		int ifindex = if_nametoindex(iface);
		if (!ifindex) {
			fprintf(stderr, "Interface %s not found\n", iface);
			return 1;
		}
		if (bpf_xdp_detach(ifindex, 0, NULL))
			fprintf(stderr, "  %s: not installed\n", iface);
		else
			printf("  %s: removed\n", iface);
	} else {
		struct if_nameindex *ifs = if_nameindex();
		if (!ifs) {
			perror("if_nameindex");
			return 1;
		}
		for (int i = 0; ifs[i].if_index; i++) {
			if (strcmp(ifs[i].if_name, "lo") == 0)
				continue;
			if (!bpf_xdp_detach(ifs[i].if_index, 0, NULL))
				printf("  %s: removed\n", ifs[i].if_name);
		}
		if_freenameindex(ifs);
	}
	return 0;
}

static void print_stats(int map_fd, int evil_only, int final)
{
	__u32 key;
	__u64 total = 0, dropped = 0;

	key = STAT_KEY_TOTAL;
	bpf_map_lookup_elem(map_fd, &key, &total);
	key = STAT_KEY_EVIL;
	bpf_map_lookup_elem(map_fd, &key, &dropped);

	double pct = total > 0 ? (double)dropped / total * 100.0 : 0.0;
	const char *label = evil_only ? "non-evil dropped" : "evil dropped";

	if (final)
		printf("[evil-filter] %llu total, %llu %s (%.1f%%)\n",
			(unsigned long long)total,
			(unsigned long long)dropped, label, pct);
	else
		printf("\r[evil-filter] %llu total, %llu %s (%.1f%%)    ",
			(unsigned long long)total,
			(unsigned long long)dropped, label, pct);
	fflush(stdout);
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-d | -u] [-e] [-i interface]\n"
		"\n"
		"Drops all inbound IPv4 packets with the RFC 3514 evil bit set.\n"
		"\n"
		"Modes:\n"
		"  (default)  Attach, show live stats, detach on Ctrl+C\n"
		"  -d         Install and exit (program persists in kernel)\n"
		"  -u         Uninstall a previously installed program\n"
		"\n"
		"Options:\n"
		"  -e         Evil-only: drop non-evil packets, allow evil ones\n"
		"  -i IFACE   Attach to specific interface (default: all non-loopback)\n"
		"  -h         Show this help\n", prog);
}

int main(int argc, char **argv)
{
	const char *iface = NULL;
	enum mode mode = MODE_RUN;
	int evil_only = 0;
	int opt;

	while ((opt = getopt(argc, argv, "hdeui:")) != -1) {
		switch (opt) {
		case 'i':
			iface = optarg;
			break;
		case 'e':
			evil_only = 1;
			break;
		case 'd':
			mode = MODE_INSTALL;
			break;
		case 'u':
			mode = MODE_UNINSTALL;
			break;
		default:
			usage(argv[0]);
			return opt == 'h' ? 0 : 1;
		}
	}

	if (mode == MODE_UNINSTALL)
		return uninstall_xdp(iface);

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	struct evil_filter_bpf *skel = evil_filter_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF program\n");
		return 1;
	}

	skel->rodata->evil_only = evil_only;

	if (evil_filter_bpf__load(skel)) {
		fprintf(stderr, "Failed to load BPF program\n");
		evil_filter_bpf__destroy(skel);
		return 1;
	}

	int prog_fd = bpf_program__fd(skel->progs.evil_filter);
	int map_fd = bpf_map__fd(skel->maps.stats);

	printf("Attaching evil-filter (XDP%s):\n",
		evil_only ? ", evil-only" : "");

	if (iface) {
		int ifindex = if_nametoindex(iface);
		if (!ifindex) {
			fprintf(stderr, "Interface %s not found\n", iface);
			evil_filter_bpf__destroy(skel);
			return 1;
		}
		if (attach_xdp(prog_fd, ifindex, iface)) {
			evil_filter_bpf__destroy(skel);
			return 1;
		}
	} else {
		struct if_nameindex *ifs = if_nameindex();
		if (!ifs) {
			perror("if_nameindex");
			evil_filter_bpf__destroy(skel);
			return 1;
		}
		for (int i = 0; ifs[i].if_index; i++) {
			if (strcmp(ifs[i].if_name, "lo") == 0)
				continue;
			attach_xdp(prog_fd, ifs[i].if_index, ifs[i].if_name);
		}
		if_freenameindex(ifs);
	}

	if (num_attached == 0) {
		fprintf(stderr, "No interfaces attached\n");
		evil_filter_bpf__destroy(skel);
		return 1;
	}

	if (mode == MODE_INSTALL) {
		printf("Installed. Use '%s -u' to uninstall.\n", argv[0]);
		evil_filter_bpf__destroy(skel);
		return 0;
	}

	/* MODE_RUN: live stats until Ctrl+C */
	printf("Running... Ctrl+C to stop\n\n");

	while (!exiting) {
		print_stats(map_fd, evil_only, 0);
		sleep(1);
	}

	printf("\n\nFinal: ");
	print_stats(map_fd, evil_only, 1);

	printf("\nCleaning up:\n");
	detach_all();
	evil_filter_bpf__destroy(skel);
	return 0;
}
