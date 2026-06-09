// SPDX-License-Identifier: GPL-2.0
//
// tracker.bpf.c — Part 1: kernel-space capture filter.
//
// A BPF_PROG_TYPE_SOCKET_FILTER program (the same mechanism `tcpdump` uses via
// SO_ATTACH_BPF) that passively inspects every frame on a packet socket, keeps only
// UDP packets to/from a configured server IP, copies the first 64 payload bytes into
// a BPF ring buffer, and lets userspace read them. It never modifies traffic and never
// touches the game process — this is the "zero-intrusion" path.
//
// Design notes:
//   * We read packet fields with bpf_skb_load_bytes() at fixed offsets instead of
//     including <linux/ip.h>/<linux/if_ether.h>. Those UAPI headers pull in <asm/...>
//     headers that often fail to resolve for the `bpf` clang target; offset-based reads
//     need only <linux/bpf.h> (for `struct __sk_buff`) and are robust everywhere.
//   * Ethernet/IP/UDP are fixed wire formats, so there is nothing version-specific to
//     relocate — no vmlinux.h / CO-RE required.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// ---- Wire-format constants -------------------------------------------------

#define ETH_HLEN     14        // bytes: dst MAC(6) + src MAC(6) + ethertype(2)
#define ETH_P_IP     0x0800    // ethertype for IPv4
#define IPPROTO_UDP  17

// Field offsets within the IPv4 header.
#define IP_OFF_VERIHL 0        // 1 byte: version<<4 | IHL (header length in 32-bit words)
#define IP_OFF_PROTO  9        // 1 byte: L4 protocol
#define IP_OFF_SADDR  12       // 4 bytes: source address
#define IP_OFF_DADDR  16       // 4 bytes: destination address

// Field offsets within the UDP header (8 bytes total).
#define UDP_OFF_SPORT 0
#define UDP_OFF_DPORT 2
#define UDP_HLEN      8

#define MAX_PAYLOAD   64

// ---- Record handed to userspace -------------------------------------------
//
// Fixed layout; the userspace side parses it by byte offset (see src/main.rs).
// IP/port fields hold raw wire bytes (network order); payload_len is a number we
// compute here (host order). Keep this struct and the REC_* offsets in main.rs in sync.
struct packet_event {
	__u32 saddr;            // offset 0  — source IP (wire bytes)
	__u32 daddr;            // offset 4  — dest IP (wire bytes)
	__u16 sport;            // offset 8  — source port (network order)
	__u16 dport;            // offset 10 — dest port (network order)
	__u16 payload_len;      // offset 12 — bytes captured into data[] (host order, 1..64)
	__u8  data[MAX_PAYLOAD]; // offset 14 — first payload bytes (zero-padded if shorter)
};

// ---- Maps ------------------------------------------------------------------

// Single MPSC ring buffer shared across CPUs (kernel >= 5.8). 256 KiB of capacity.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

// ---- Configuration (set from userspace before load) ------------------------
//
// `const volatile` puts this in .rodata; libbpf maps it before the program loads and
// the verifier treats the loaded value as constant (so a 0 target prunes the filter
// branch entirely). Stored in native byte order to match the wire bytes we read below.
// 0 means "match every UDP packet" — used by the loopback smoke test.
const volatile __u32 target_ip = 0;

// ---- Program ---------------------------------------------------------------

SEC("socket")
int capture_udp(struct __sk_buff *skb)
{
	// L2: ethertype must be IPv4. (VLAN-tagged 802.1Q frames are not handled — see README.)
	__u16 eth_proto;
	if (bpf_skb_load_bytes(skb, ETH_HLEN - 2, &eth_proto, sizeof(eth_proto)) < 0)
		return 0;
	if (eth_proto != bpf_htons(ETH_P_IP))
		return 0;

	const __u32 ip_off = ETH_HLEN;

	// L3: IPv4 header length and protocol.
	__u8 ver_ihl;
	if (bpf_skb_load_bytes(skb, ip_off + IP_OFF_VERIHL, &ver_ihl, sizeof(ver_ihl)) < 0)
		return 0;
	__u32 ihl = (ver_ihl & 0x0F) * 4;       // IHL is in 32-bit words
	if (ihl < 20)                            // minimum valid IPv4 header
		return 0;

	__u8 proto;
	if (bpf_skb_load_bytes(skb, ip_off + IP_OFF_PROTO, &proto, sizeof(proto)) < 0)
		return 0;
	if (proto != IPPROTO_UDP)
		return 0;

	__u32 saddr, daddr;
	if (bpf_skb_load_bytes(skb, ip_off + IP_OFF_SADDR, &saddr, sizeof(saddr)) < 0)
		return 0;
	if (bpf_skb_load_bytes(skb, ip_off + IP_OFF_DADDR, &daddr, sizeof(daddr)) < 0)
		return 0;

	// Server filter: match either direction (client->server or server->client).
	if (target_ip != 0 && saddr != target_ip && daddr != target_ip)
		return 0;

	// L4: UDP ports and payload offset (UDP header starts right after the IP header).
	const __u32 udp_off = ip_off + ihl;
	__u16 sport, dport;
	if (bpf_skb_load_bytes(skb, udp_off + UDP_OFF_SPORT, &sport, sizeof(sport)) < 0)
		return 0;
	if (bpf_skb_load_bytes(skb, udp_off + UDP_OFF_DPORT, &dport, sizeof(dport)) < 0)
		return 0;

	const __u32 payload_off = udp_off + UDP_HLEN;

	// How many payload bytes are actually present? skb->len is the full frame length.
	__u32 avail = skb->len > payload_off ? skb->len - payload_off : 0;
	__u32 copy_len = avail < MAX_PAYLOAD ? avail : MAX_PAYLOAD;
	if (copy_len == 0)
		return 0;                        // header-only datagram, nothing to capture

	// Reserve space in the ring buffer. NULL => buffer full; drop rather than block.
	struct packet_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return 0;

	ev->saddr = saddr;
	ev->daddr = daddr;
	ev->sport = sport;
	ev->dport = dport;
	ev->payload_len = (__u16)copy_len;
	// Ring-buffer memory is NOT pre-zeroed — clear the tail so we never leak stale bytes.
	__builtin_memset(ev->data, 0, sizeof(ev->data));

	// The verifier must prove this variable-length write stays within data[64];
	// the explicit clamp below makes copy_len <= 64 provable at this instruction.
	if (copy_len > MAX_PAYLOAD)
		copy_len = MAX_PAYLOAD;
	if (bpf_skb_load_bytes(skb, payload_off, ev->data, copy_len) < 0) {
		bpf_ringbuf_discard(ev, 0);      // copy failed; release the reservation
		return 0;
	}

	bpf_ringbuf_submit(ev, 0);

	// A socket filter's return value is the snap length the kernel queues on the packet
	// socket's receive buffer. We never recv() that socket — all data flows through the
	// ring buffer — so return 0 to keep the socket queue empty and avoid wasting memory.
	return 0;
}

// Ring-buffer helpers are GPL-only kernel symbols, so the program must declare a
// GPL-compatible license or the verifier will reject the load.
char _license[] SEC("license") = "GPL";
