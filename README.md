# bald

A linker built to be the fastest in the world. Correct first, then fast —
in that order of proof, the reverse order of design effort.

## Status

v0: links ELF x86-64 relocatable objects into static executables.

- Zero-copy mmap parsing, rayon-parallel throughout
- Fused parallel copy + relocate into the output mmap
- GOTPCREL relaxation (psABI `mov`→`lea`, `call *`→direct) with real GOT
  fallback
- Weak / common / duplicate / undefined symbol semantics with batch
  diagnostics
- ~3.5–4× faster than GNU ld on the (small, synthetic) starter benchmark

See [DESIGN.md](DESIGN.md) for the architecture, the performance techniques
adopted from mold and wild, and the roadmap (archives → TLS → COMDAT →
dynamic linking).

## Usage

```
bald -o <output> [-e <entry>] [--stats] <objects>...
```

`--stats` prints per-phase wall times to stderr.

## Development

```
cargo test            # integration tests: compile with cc, link, run, assert
cargo build --release
scripts/bench.sh      # synthetic benchmark vs system linkers
```
