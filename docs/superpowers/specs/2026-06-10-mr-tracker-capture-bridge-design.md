# mr-tracker-linux — Capture Bridge (Phase 1) Design

- **Date:** 2026-06-10
- **Status:** Approved for planning
- **Author:** syedfarzeen18@gmail.com (with Claude Code)
- **Scope:** Phase 1 — kernel→userspace telemetry capture bridge + stubbed API client. No GUI.

---

## 1. Context & Goal

A "zero-intrusion" Marvel Rivals stat tracker for Linux (game run via Steam Proton). To
avoid the ban risk associated with reading game process memory, the tracker observes the
game **passively at the network layer** using eBPF — exactly the mechanism `tcpdump`/libpcap
use (`SO_ATTACH_BPF` on a packet socket).

Phase 1 builds the **safe memory bridge** only: a C eBPF socket-filter program that copies
the first 64 bytes of matching UDP payloads into a BPF ring buffer, and a Rust daemon
(libbpf-rs) that loads it, attaches it to a configurable interface, and prints the raw
payload as hex. A non-functional API-client module is scaffolded to anticipate phase 2.

## 2. Critical Reality-Checks (recorded so expectations are explicit)

1. **The payload will almost certainly be opaque.** Marvel Rivals is built on Unreal
   Engine 5. UE5 gameplay traffic is UDP, but it is a proprietary serialized bitstream and
   commonly has packet encryption enabled. The captured 64 bytes will likely be
   high-entropy data that cannot be parsed into game stats without reverse-engineering the
   protocol. What the capture *reliably* yields: packet sizes, timing/cadence, bidirectional
   flow — enough to infer "match in progress," round transitions, etc.
2. **Authoritative stats come from the API, not the wire.** `marvelrivalsapi.com` (a
   community REST API, not official NetEase) is the real source for career stats, match
   history, and leaderboards. The intended end architecture is *both*: eBPF as a live
   "something is happening now" signal, and the API for the actual numbers.
3. **ToS honesty.** Passive capture of one's own traffic is the lowest-risk technique that
   exists (no process interaction at all). It is materially safer than memory reading. It is
   **not** zero-risk or sanctioned — NetEase's ToS likely prohibits third-party tools
   categorically. Proceed informed.

## 3. Non-Goals (Phase 1)

- No GUI of any kind.
- No protocol decoding / payload interpretation.
- No live HTTP calls to the API (client is a compiling stub only).
- No packaging/installer; manual `cargo build` + run.

## 4. Architecture

```
            ┌──────────────────────── kernel space ────────────────────────┐
NIC (eth0)  │  AF_PACKET/SOCK_RAW socket  ──SO_ATTACH_BPF──►  capture_udp()  │
   ─────────┼─►  (all frames, both dirs)                      SEC("socket")  │
            │                                                      │         │
            │                          parse eth→ip→udp, filter target IP    │
            │                                                      │         │
            │                              bpf_ringbuf_reserve/submit         │
            │                                                      │         │
            │                              ┌───────────────────────▼───────┐ │
            │                              │ BPF_MAP_TYPE_RINGBUF "events"  │ │
            └──────────────────────────────┴───────────────┬───────────────┘ │
                                                            │  (mmap'd, shared)
            ┌──────────────────────── user space ──────────▼───────────────────┐
            │  libbpf-rs: open→set rodata.target_ip→load→attach                 │
            │  RingBuffer::poll(100ms) ► callback ► parse record ► hexdump      │
            └───────────────────────────────────────────────────────────────────┘
```

Data path is one-way kernel→user via the ring buffer. The packet socket is only the
**attach vehicle**; userspace never `recv()`s it.

## 5. Component 1 — Kernel eBPF (`src/bpf/tracker.bpf.c`)

- **Program type / section:** `BPF_PROG_TYPE_SOCKET_FILTER`, `SEC("socket")`.
- **Headers:** UAPI wire structs (`<linux/if_ether.h>`, `<linux/ip.h>`, `<linux/udp.h>`,
  `<linux/in.h>`) + `<linux/bpf.h>`, `<bpf/bpf_helpers.h>`, `<bpf/bpf_endian.h>`.
  **No `vmlinux.h`/CO-RE** — Ethernet/IP/UDP are fixed wire formats, not version-varying
  kernel internals, so CO-RE relocation buys nothing here and is omitted for build
  simplicity.
- **Parsing:** uses `bpf_skb_load_bytes(skb, offset, dst, len)` at computed offsets rather
  than direct packet-pointer access — simpler to satisfy the verifier and robust across
  kernels.
  - L2: read `h_proto`; require `ETH_P_IP`.
  - L3: read `struct iphdr` at `ETH_HLEN`; require `IPPROTO_UDP`; compute `ihl*4`
    (reject if `< sizeof(iphdr)`).
  - Filter: if `target_ip != 0`, require `iph.saddr == target_ip || iph.daddr == target_ip`
    (matches both directions).
  - L4: read `struct udphdr`; payload offset = `ETH_HLEN + ihl*4 + sizeof(udphdr)`.
- **Configuration:** `const volatile __u32 target_ip = 0;` global in `.rodata`, set from
  userspace before `load()`. `0` ⇒ match all (used by the loopback smoke test).
- **Record emitted** (fixed size, simplest correct option):
  ```c
  struct packet_event {
      __u32 saddr, daddr;     // network byte order (copied from packet)
      __u16 sport, dport;     // network byte order (copied from packet)
      __u16 payload_len;      // host byte order (computed: bytes actually captured, 1..64)
      __u8  data[64];         // first payload bytes; zero-padded if shorter
  };
  ```
- **Copy length safety:** `copy_len = min(available, 64)`; an explicit
  `if (copy_len > 64) copy_len = 64;` immediately precedes the variable-length
  `bpf_skb_load_bytes` so the verifier can prove the write stays within `data[64]`.
- **Ring buffer:** `BPF_MAP_TYPE_RINGBUF`, 256 KiB. `reserve` → fill → `submit`; `discard`
  if the payload copy fails; drop (return) if `reserve` returns NULL (buffer full).
- **Return value:** **always `0`.** A socket filter's return value is the snap length kept
  in the packet socket's receive queue. Since userspace never reads that queue, returning 0
  keeps it empty (no wasted kernel memory) while side effects (the ring-buffer submit)
  still occur during program execution.
- **License:** `char _license[] SEC("license") = "GPL";` (ring-buffer helpers require a
  GPL-compatible license).

## 6. Component 2 — Userspace Daemon (`src/main.rs`)

Crates: `libbpf-rs` (+ `libbpf-cargo` build-dep), `libc`, `clap` (derive), `ctrlc`,
`anyhow`.

Flow:
1. **Args (`clap`):** `--iface <NAME>` (default `eth0`), `--target-ip <A.B.C.D>` (optional;
   omitted ⇒ match-all).
2. **`RLIMIT_MEMLOCK`:** raise to infinity (harmless on modern kernels with memcg
   accounting; required on < 5.11).
3. **Skeleton:** `open()` → set `rodata.target_ip` (network-order `u32`) → `load()`
   (verifier + map creation happen here).
4. **Attach:** `socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))` → resolve ifindex via
   `if_nametoindex` → `bind` a `sockaddr_ll` to that ifindex →
   `setsockopt(fd, SOL_SOCKET, SO_ATTACH_BPF, &prog_fd, …)`.
5. **Poll:** `RingBufferBuilder::add(events_map, callback)` → `build()` → loop
   `poll(Duration::from_millis(100))`; treat `EINTR` as a normal wakeup (Ctrl-C).
6. **Callback:** manual-parse the byte slice (no `unsafe` cast — avoids alignment/Pod
   concerns):
   - `saddr/daddr` = bytes `0..4` / `4..8` as IP octets directly (network order = octet
     order).
   - `sport/dport` via `u16::from_be_bytes` (network order).
   - `payload_len` via native-endian (host order; it was computed kernel-side).
   - `data` starts at offset 14; hexdump `data[..payload_len]` (xxd-style: offset, hex,
     ASCII gutter).
7. **Shutdown:** `ctrlc` sets an `AtomicBool`; poll loop exits; resources drop cleanly.

### Error / permission matrix (explicit constraint)

| Failure point | errno | Message (via `anyhow::Context`) |
|---|---|---|
| `skel.load()` | EPERM/EACCES | "loading the BPF object needs CAP_BPF or root" |
| `socket(AF_PACKET)` | EPERM | "AF_PACKET raw socket needs CAP_NET_RAW or root" |
| `if_nametoindex` | ENODEV | "interface '<iface>' not found — list with `ip link`" |
| `setsockopt(SO_ATTACH_BPF)` | EPERM | "attaching BPF to the socket needs CAP_NET_ADMIN (or CAP_BPF)" |

`main() -> anyhow::Result<()>` prints the full error chain. Recommended non-root path:
`sudo setcap cap_net_raw,cap_net_admin,cap_bpf+ep ./target/release/mr-tracker`.

## 7. Component 3 — API Client Stub (`src/api.rs`)

Compiling scaffold only (no HTTP dependency yet):

- `pub struct MarvelRivalsClient { base_url: String, api_key: String }`
- `MarvelRivalsClient::from_env()` — reads `MARVEL_RIVALS_API_KEY`; base URL constant.
- Stubbed methods (e.g. `get_player(&self, name)`, `get_match_history(&self, id)`) returning
  `anyhow::bail!("not implemented — phase 2")`, with doc comments naming the expected
  endpoints (to be verified against marvelrivalsapi.com docs in phase 2).
- Phase 2 will add `reqwest` + `serde` and the `x-api-key` auth header. Marked with module
  TODOs.

The stub is **not wired into `main`'s run path** in phase 1 (kept off the critical path);
it exists to fix the project's module seam.

## 8. Project Layout

```
mr-tracker-linux/
├── Cargo.toml
├── build.rs                 # libbpf-cargo SkeletonBuilder
├── README.md
├── docs/superpowers/specs/2026-06-10-mr-tracker-capture-bridge-design.md
└── src/
    ├── bpf/tracker.bpf.c     # Component 1
    ├── main.rs               # Component 2
    └── api.rs                # Component 3 (stub)
```

## 9. Dependencies & Toolchain (Arch Linux)

- **Pacman:** `rust` (or rustup), `clang`, `llvm`, `libbpf`, `elfutils` (libelf), `zlib`,
  `pkgconf`. Optional: `bpf` (bpftool, for `btf dump`/debugging).
- **Kernel:** Arch ships current 6.x with `CONFIG_BPF*`, BTF, and `BPF_MAP_TYPE_RINGBUF`
  (≥ 5.8) — no special config needed.
- **Cargo:** `libbpf-rs`, `libbpf-cargo`, `libc`, `clap`, `ctrlc`, `anyhow`.

## 10. Build & Run

```sh
cargo build --release
# Option A: run as root
sudo ./target/release/mr-tracker --iface <iface> --target-ip <server-ip>
# Option B: grant capabilities once, then run unprivileged
sudo setcap cap_net_raw,cap_net_admin,cap_bpf+ep ./target/release/mr-tracker
./target/release/mr-tracker --iface <iface> --target-ip <server-ip>
```

Under Proton the game uses the host network stack, so `<iface>` is the real uplink
(`wlan0` / `enpXsY` / etc.; `eth0` is only the default). Find it with `ip link`.

## 11. Testing Strategy (no game required)

eBPF programs aren't unit-testable in the usual sense; verification is end-to-end:

1. **Loopback smoke test (primary):**
   ```sh
   sudo ./target/release/mr-tracker --iface lo --target-ip 127.0.0.1
   # in another shell:
   echo -n "HELLO_RIVALS" | nc -u -w1 127.0.0.1 9999
   ```
   Expect a hexdump containing `48 45 4c 4c 4f 5f 52 49 56 41 4c 53` / `HELLO_RIVALS`.
   (Note: `lo` frames carry a pseudo-Ethernet header; `ETH_HLEN` parsing still applies.)
2. **Real-interface check:** repeat against the actual uplink with a known UDP destination.
3. **Permission paths:** run without privileges and confirm each error-matrix message fires
   with the right guidance.
4. **Verifier sanity:** if `load()` is rejected, inspect with `bpftool prog` and `dmesg`;
   the variable-length-copy clamp is the most likely culprit to revisit.

## 12. Future Phases (out of scope now)

- Phase 2: implement the API client (`reqwest`/`serde`, auth), persist match results.
- Phase 3: correlate live ring-buffer signal (match-active detection) with API stats.
- Phase 4: GUI.
```

