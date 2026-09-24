# bald

Bald is a linker for ELF, Mach-O, PE/COFF, and WebAssembly, with parallel
linking and incremental relink support.

## Supported formats

| Format | Targets | Outputs |
|---|---|---|
| ELF | x86-64, i386, AArch64, RISC-V 64, RISC-V 32, LoongArch 64/32, 32-bit ARM (EABI5, little-endian), SuperH SH-4 (little-endian), ppc64le (ELFv2), ppc64 (big-endian ELFv1), 32-bit PowerPC (big-endian), s390x (big-endian), m68k (big-endian), SPARC V9 (sparc64, big-endian), and the big-endian forms of AArch64, 32-bit ARM (BE8), RISC-V 64/32 and SH-4 | Static and dynamic executables, shared libraries, relocatable objects |
| Mach-O | arm64, x86-64 | Executables, dylibs, relocatable objects |
| PE/COFF | x86-64, ARM64 | Executables and DLLs |
| WebAssembly (experimental) | wasm32, wasm64 | See the [backend guide](crates/bald-wasm/README.md) |

The [compatibility reference](docs/compatibility.md) describes supported
options, format-specific behavior, and limitations. See
[DESIGN.md](DESIGN.md) for architecture and [BENCHMARKS.md](BENCHMARKS.md)
for measured performance and reproduction instructions.

## Usage

```
bald -o <output> [-e <entry>] [-L <dir>] [-l <name>] [--stats] <objects/archives>...
```

`--stats` prints per-phase wall times to stderr.

Environment controls are centralized and documented in
[ENVIRONMENT.md](ENVIRONMENT.md). Supported controls, developer diagnostics,
benchmark-only overrides, and private subprocess handshakes are kept
separate there.

## Development

Install uv, then provision the repository's pinned, uv-managed Python once:

```
uv python install
```

Python developer tooling never uses the system interpreter.

```
scripts/test-all.sh   # project gate: tests, skip census, harnesses, fuzz build
cargo build --release # binary lands in target/release/bald
scripts/bench.sh      # synthetic benchmark vs system linkers
```

See [scripts/README.md](scripts/README.md) for the developer-tooling catalog
and [fuzz/corpus/README.md](fuzz/corpus/README.md) for the coverage-guided
parser corpora and their content-addressed filenames.

The project is a cargo workspace of small crates so release builds parallelize
codegen across crates and an edit only recompiles its crate and dependents.
`crates/bald` is the CLI
driver and owns the integration tests; the ELF pipeline flows
elf → args/input → resolve → gc → layout-{types,bin,dyn} + reloc +
eh-frame → layout → output-{apply,dyn} → output, and the Mach-O backend
mirrors it under `crates/bald-macho-*`.
