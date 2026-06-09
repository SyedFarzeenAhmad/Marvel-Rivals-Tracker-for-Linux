# mr-tracker-linux

A **zero-intrusion** Marvel Rivals telemetry tap for Linux. It never reads the game's
process memory; instead it passively observes network traffic with an eBPF socket filter
— the same kernel mechanism `tcpdump`/`libpcap` use (`SO_ATTACH_BPF`). This avoids the
ban risk associated with memory injection.

**Phase 1 (this code) builds the capture bridge only:**

- **Part 1 — `src/bpf/tracker.bpf.c`** (kernel, C): a `SOCKET_FILTER` eBPF program that
  keeps UDP packets to/from a target server IP, copies the first 64 payload bytes into a
  **BPF ring buffer**, and discards everything else.
- **Part 2 — `src/main.rs`** (user space, Rust + `libbpf-rs`): loads the object, attaches
  it to an interface, polls the ring buffer, and prints each payload as a hexdump.
- **`src/api.rs`**: a compiling stub for the [marvelrivalsapi.com] REST client (phase 2).

There is no GUI.

> [!IMPORTANT]
> **Read this before expecting parsed stats.** Marvel Rivals runs on Unreal Engine 5; its
> UDP traffic is a proprietary serialized bitstream and is commonly encrypted. The 64
> captured bytes will most likely be **opaque/high-entropy** — useful for packet sizes,
> timing, and "is a match happening" signals, but not directly parseable into K/D/A. The
> authoritative source for real stats is the **API** (`src/api.rs`, phase 2), not the wire.
>
> Also: passively capturing *your own* traffic is the lowest-risk technique that exists,
> but NetEase's Terms of Service likely prohibit third-party tools categorically.
> Lower-risk is not zero-risk. Proceed informed.

---

## Requirements (Arch Linux)

The build compiles C to BPF (needs `clang`) and builds a vendored `libbpf` (needs a C
toolchain + `elfutils`/`zlib`).

```sh
sudo pacman -S --needed rust clang llvm libbpf elfutils zlib pkgconf base-devel
# optional, handy for debugging BPF:  sudo pacman -S bpf
```

- **Kernel:** any current Arch kernel (6.x) works — it has `CONFIG_BPF*`, BTF, and the
  ring-buffer map type (`>= 5.8`). No kernel reconfiguration needed.
- **Rust:** recent stable (via `pacman -S rust` or `rustup`). No nightly required.

> **Note:** eBPF is Linux-only. If you keep the source on Windows, build and run on the
> Arch machine (or a Linux VM with the kernel headers/BTF available) — not on Windows.

## Build

```sh
cargo build --release
```

`build.rs` compiles `src/bpf/tracker.bpf.c` with `clang -target bpf` and generates the
typed skeleton `src/bpf/tracker.skel.rs` (git-ignored), which `main.rs` includes.

## Run

The daemon needs three capabilities: load BPF (`CAP_BPF`), open a raw packet socket
(`CAP_NET_RAW`), and attach the filter (`CAP_NET_ADMIN`).

```sh
# Option A — just run as root:
sudo ./target/release/mr-tracker --iface <iface> --target-ip <server-ip>

# Option B — grant capabilities once, then run unprivileged:
sudo setcap cap_net_raw,cap_net_admin,cap_bpf+ep ./target/release/mr-tracker
./target/release/mr-tracker --iface <iface> --target-ip <server-ip>
```

Flags:

| Flag | Default | Meaning |
|------|---------|---------|
| `-i, --iface <NAME>` | `eth0` | Interface to capture on. |
| `-t, --target-ip <IPv4>` | (none) | Only capture UDP to/from this IP. Omitted ⇒ all UDP. |

**Finding your interface:** under Steam Proton the game uses the host network stack, so
capture on your real uplink. It is rarely literally `eth0`:

```sh
ip link            # shows wlan0 / enp3s0 / etc.
```

**Finding the server IP** (while in a match): `ss -u -p -n` or `sudo tcpdump -ni <iface> udp`
will show the remote UDP peers; the game server is the high-traffic one.

## Verify it works (no game required)

This smoke test proves the whole kernel→user bridge end to end:

```sh
# terminal 1 — capture all UDP on loopback
sudo ./target/release/mr-tracker --iface lo --target-ip 127.0.0.1

# terminal 2 — send a known payload
echo -n "HELLO_RIVALS" | nc -u -w1 127.0.0.1 9999
```

Expected output in terminal 1:

```
127.0.0.1:xxxxx -> 127.0.0.1:9999  (12 bytes)
  0000  48 45 4c 4c 4f 5f 52 49 56 41 4c 53               |HELLO_RIVALS|
```

## Example output (against the game)

```
$ sudo ./target/release/mr-tracker --iface wlan0 --target-ip 203.0.113.42
[mr-tracker] capturing UDP on wlan0 for server 203.0.113.42 — Ctrl-C to stop
203.0.113.42:7777 -> 192.168.1.20:51000  (64 bytes)
  0000  9a 3f c1 04 7e 22 ab 90 5d 11 e8 33 0c f7 41 6b   |.?..~"..]..3..Ak|
  0010  ...
```

(The bytes will look random if the stream is encrypted — that's expected; see the note above.)

## Troubleshooting

- **`failed to load/verify the BPF program`** — run as root / with the capabilities above.
  If it's a verifier rejection (not a permission error), inspect with `sudo bpftool prog`
  and `sudo dmesg | tail`. The most likely culprit to revisit is the variable-length
  payload copy in `tracker.bpf.c`.
- **`interface '<x>' not found`** — pick a real interface from `ip link`.
- **No packets on `lo`** — some setups present loopback frames differently; repeat the
  smoke test on your real interface with a reachable UDP destination.
- **`clang` errors during `cargo build`** — install `clang`/`llvm`; ensure the BPF target
  is available (`clang -print-targets | grep bpf`).
- **VLAN-tagged networks** — the filter assumes untagged Ethernet (ethertype at offset 12).
  802.1Q frames aren't handled; uncommon on a client PC.
- **`libbpf-rs` API churn** — this code targets `libbpf-rs` / `libbpf-cargo` **0.26**
  (pinned in `Cargo.toml`). The skeleton API (e.g. `open(&mut MaybeUninit<_>)`,
  `open_skel.maps.rodata_data`) has changed across `0.x` minor releases. If you bump to a
  newer minor version and hit errors around `open()` or the `.rodata` accessor, that's the
  cause — check the version's examples.

## Roadmap

- **Phase 2:** implement `src/api.rs` (`reqwest` + `serde`, `x-api-key` auth) for real
  career/match stats; persist match results.
- **Phase 3:** correlate the live ring-buffer signal (match-active / packet cadence) with
  API stats.
- **Phase 4:** GUI.

See `docs/superpowers/specs/2026-06-10-mr-tracker-capture-bridge-design.md` for the full
design.

[marvelrivalsapi.com]: https://marvelrivalsapi.com/
