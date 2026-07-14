# bald

A linker built to be the fastest in the world. Correct first, then fast —
in that order of proof, the reverse order of design effort.

## Status

Links real C, C++ (exceptions included), and Rust programs the stock
toolchains produce — `gcc hello.c` works with zero flags. Static
(musl/glibc), dynamic (against libc.so, libstdc++.so, your own .so),
position-independent (PIE, the modern default), and shared libraries
(`-shared`, exported dynsym + DT_SONAME, dlopen-able). ELF x86-64.

Also links **Mach-O** for macOS — arm64 (Apple Silicon) and x86-64 —
producing executables, dylibs (`-dylib`), and dynamic executables that
import from dylibs, with stubs/GOT and non-lazy binds, `__unwind_info`
for C++ exceptions, and an ad-hoc `LC_CODE_SIGNATURE` (required to run on
arm64). Verified structurally with the LLVM binutils and differentially
against `ld64.lld`.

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
  .dynsym/.hash/.gnu.hash, DT_NEEDED, DT_FLAGS_1
- Shared libraries (`-shared`): exported dynsym, DT_SONAME, symbolic
  R_X86_64_64 for address-taken imports (process-wide pointer equality),
  weak imports bound to 0, transitive DT_NEEDED
- Symbol versioning (verneed/.gnu.version), RELRO + BIND_NOW
  (`-z relro`/`-z now`, PT_GNU_RELRO), `--build-id`
- IFUNC/IRELATIVE, --gc-sections, SHF_MERGE dedup, COMDAT, TLS,
  .eh_frame rebuild + .eh_frame_hdr, `-E`/`--export-dynamic`,
  `-rpath` (DT_RUNPATH), `--whole-archive`, `--version-script`
  (symbol filtering + verdef)

See [DESIGN.md](DESIGN.md) for the architecture, the performance
techniques adopted from mold and wild, and the roadmap (macOS/Mach-O
support is the next major target).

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
