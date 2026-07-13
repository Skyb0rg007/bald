# bald

A linker built to be the fastest in the world. Correct first, then fast —
in that order of proof, the reverse order of design effort.

## Status

Links real C, C++ (exceptions included), and Rust programs the stock
toolchains produce — `gcc hello.c` works with zero flags. Static
(musl/glibc), dynamic (against libc.so, libstdc++.so, your own .so),
and position-independent (PIE, the modern default). ELF x86-64.

- Zero-copy mmap parsing, rayon-parallel throughout
- Fused parallel copy + relocate into the output mmap
- GOTPCREL relaxation (psABI `mov`→`lea`, `call *`→direct) with real GOT
  fallback
- Archives (GNU + thin) with lazy extraction via a reachability fixpoint —
  circular archive deps link without `--start-group`
- `-L`/`-l` library search
- TLS (LE/IE, and GD/LD relaxed to LE) with PT_TLS
- COMDAT group deduplication (C++ vague linkage)
- Weak / common / duplicate / undefined symbol semantics with batch
  diagnostics
- ~3.5–4× faster than GNU ld on the (small, synthetic) starter benchmark

- Dynamic + PIE executables: PT_INTERP, lazy-binding PLT, GLOB_DAT/COPY
  relocations (with glibc's alias sets), R_X86_64_RELATIVE for ASLR,
  .dynsym/.hash, DT_NEEDED, DT_FLAGS_1
- IFUNC/IRELATIVE, --gc-sections, SHF_MERGE dedup, COMDAT, TLS,
  .eh_frame rebuild + .eh_frame_hdr

See [DESIGN.md](DESIGN.md) for the architecture, the performance
techniques adopted from mold and wild, and the roadmap (shared-library
output → RELRO/BIND_NOW → symbol versioning → .gnu.hash).

## Usage

```
bald -o <output> [-e <entry>] [-L <dir>] [-l <name>] [--stats] <objects/archives>...
```

`--stats` prints per-phase wall times to stderr.

## Development

```
cargo test            # integration tests: compile with cc, link, run, assert
cargo build --release
scripts/bench.sh      # synthetic benchmark vs system linkers
```
