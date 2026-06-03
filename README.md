# evil-bit

eBPF tools implementing [RFC 3514](https://www.rfc-editor.org/rfc/rfc3514) — the "evil bit" in the IPv4 header.

- **evil-set**: Sets the evil bit on all outbound packets (TC egress)
- **evil-filter**: Drops all inbound packets with the evil bit set (XDP)

Build with `nix-shell --run make`, run with `sudo`.
