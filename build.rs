//! Build script: compile the eBPF C source and generate a typed Rust skeleton.
//!
//! `libbpf-cargo`'s `SkeletonBuilder` runs `clang -target bpf` over `tracker.bpf.c`,
//! reads the BTF embedded in the resulting object, and emits `tracker.skel.rs` — a
//! strongly-typed module exposing the program's maps, programs, and `.rodata` globals.
//! `src/main.rs` pulls that file in with `include!`.

use std::env;
use std::path::PathBuf;

use libbpf_cargo::SkeletonBuilder;

const SRC: &str = "src/bpf/tracker.bpf.c";

fn main() {
    // Generate the skeleton next to its source so main.rs can include it by a stable path.
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is always set"));
    let out = manifest_dir.join("src/bpf/tracker.skel.rs");

    SkeletonBuilder::new()
        .source(SRC)
        .build_and_generate(&out)
        .expect(
            "failed to build eBPF object / generate skeleton — \
             is `clang` installed and does this target support BPF?",
        );

    // Only rerun when the eBPF source changes (the skeleton is otherwise stable).
    println!("cargo:rerun-if-changed={SRC}");
}
