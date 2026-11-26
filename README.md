# bald

Bald is a linker for ELF, Mach-O, PE/COFF, and WebAssembly, with parallel
linking and incremental relink support.

## License

Bald's original code is licensed under [MIT](LICENSE). Vendored dependencies
retain their own licenses and notices.

## Supported formats

| Format | Targets | Outputs |
|---|---|---|
| ELF | x86-64, i386, AArch64, RISC-V 64, RISC-V 32, LoongArch 64/32, 32-bit ARM (EABI5, little-endian), SuperH SH-4 (little-endian), ppc64le (ELFv2), ppc64 (big-endian ELFv1 and ELFv2), 32-bit PowerPC (big-endian), s390x (big-endian), m68k (big-endian), SPARC V9 (sparc64, big-endian), and the big-endian forms of AArch64, 32-bit ARM (BE8), RISC-V 64/32 and SH-4 | Static and dynamic executables, shared libraries, relocatable objects |
| Mach-O | arm64, x86-64 | Executables, dylibs, relocatable objects |
| PE/COFF | x86-64, ARM64 | Executables and DLLs |
| WebAssembly | wasm32, wasm64 | See the [backend guide](crates/bald-wasm/README.md) |

The [compatibility reference](docs/compatibility.md) describes supported
options and limitations. See [DESIGN.md](DESIGN.md) for architecture and
[BENCHMARKS.md](BENCHMARKS.md) for performance.

## Installing

npm packages are not published yet; see [npm packaging](npm/README.md).

Install with Cargo (Rust 1.100 or newer) from the repository, or with
`--path crates/<package>` from a checkout:

```
cargo install --locked --git https://github.com/kevinheavey/bald bald
```

| Package | Installs | Links |
|---|---|---|
| `bald` | `bald` | ELF, Mach-O, PE/COFF and WebAssembly (`--wasm`) |
| `bald-elf` | `bald-elf` | ELF |
| `bald-macho` | `bald-macho` | Mach-O |
| `bald-pe` | `bald-pe` | PE/COFF |
| `bald-wasm` | `bald-wasm` and `bald-wasm-lto` | WebAssembly |
| `bald-lto-build` (internal tooling) | `bald-lto-build` | Builds the LTO helper |

The default `lto` feature enables link-time optimization. For `bald`,
`bald-macho`, `bald-pe` and `bald-wasm`, install a shared LLVM development SDK
and a C++17 compiler first; Cargo builds and embeds the matching LTO helper:

- Debian/Ubuntu: `sudo apt-get install clang llvm-dev`.
- macOS: `brew install llvm`; Xcode alone does not supply the SDK.
- Windows: in the MSYS2 CLANG64 terminal run
  `pacman -S --needed mingw-w64-clang-x86_64-clang mingw-w64-clang-x86_64-llvm`,
  then in PowerShell set
  `$env:LLVM_CONFIG = 'C:/msys64/clang64/bin/llvm-config.exe'` and run the
  `cargo install` above (MSVC host toolchain). MSYS2's shared LLVM and
  `libLTO.dll` must stay installed for LTO. The standard LLVM Windows installer
  does not supply this SDK; `scripts/setup-windows.ps1` builds an MSVC SDK
  instead.

`LLVM_CONFIG` selects the `llvm-config`; `CXX` overrides the C++ compiler (it
must match the SDK's C++ ABI). A static-only LLVM fails the build.

Without LTO, no LLVM installation is needed:

```sh
cargo install --locked --git https://github.com/kevinheavey/bald bald --no-default-features
```

This disables LLVM LTO, ELF's GNU linker-plugin LTO and the `bald-wasm-lto`
worker; bitcode inputs then report that the linker was built without LTO. The
`-lib` crates expose the same `lto` feature (`default-features = false`).

`bald-elf` needs no SDK: its LTO loads the compiler's GNU linker plugin
(LLVMgold or GCC's `liblto_plugin`).

LLVM's shared libraries remain runtime dependencies; using a different LLVM
than the build SDK may require a matching helper. See
[LTO.md](crates/bald-wasm/LTO.md). Do not force
`-C target-feature=+crt-static`: static glibc cannot safely load LLVM's dynamic
thread-local storage.

### Using it from a compiler

Keep the compiler's usual link and LTO options and give the linker's absolute
path:

| Compiler and target | Option |
|---|---|
| clang: ELF, Mach-O, MinGW | `--ld-path=/path/to/bald` (or `bald-elf`, `bald-macho`, `bald-pe`) |
| clang: WebAssembly | `-fuse-ld=/path/to/bald-wasm` (or `bald`); its Wasm driver ignores `--ld-path` |
| clang: MSVC (`*-windows-msvc`) | `-fuse-ld=lld -B<dir>`, where `<dir>/lld-link` is a symbolic link to `bald-pe` or `bald` |
| gcc: ELF | `-B<dir>`, where `<dir>/ld` is a symbolic link to `bald` or `bald-elf` (or `-fuse-ld=lld -B<dir>` with `<dir>/ld.lld`) |

A symbolic link on `PATH` is not enough for clang: it prefers the `lld-link`
or `wasm-ld` beside itself. A cross MinGW gcc runs its configured `ld` by
absolute path, ignoring `-B`; use clang's
`--target=x86_64-w64-mingw32 --ld-path=...`.

The program name chooses the command-line conventions. As `bald` or `ld` it
takes GNU ld's options (ld64's for Mach-O inputs). As `ld.lld`, `ld64.lld`,
`lld-link` (or `link`) or `wasm-ld` it takes that LLD driver's options. The
native linkers' `--version` reports "compatible with GNU linkers", which build
systems look for.

ELF links behave as LLD 23 by default. Where GNU ld and LLD differ (archive
member choice, `--as-needed` read order, COMMON symbols, linker-script
placement), select GNU ld's behaviour, in order of precedence:

| How | Effect |
|---|---|
| `--personality=gnu` or `--personality=lld` | Overrides everything below (`-Wl,--personality=gnu` through a driver). |
| Run as `ld.lld` or `ld.bfd` (or `<target>-ld.bfd`) | That linker's behaviour, whatever the environment says. |
| `BALD_PERSONALITY=gnu` or `lld` | Applies to every other name. |

## Usage

```
bald -o <output> [-e <entry>] [-L <dir>] [-l <name>] [--stats] <objects/archives>...
```

`--stats` prints per-phase wall times to stderr.

Links leave room in the output for later relinks to patch it in place, unless
the command line looks like a release build (`-O1` and above, an LTO level of
1 and above, `-s`, ICF, `-r`, or a GCC driver given `-O1` and above, `-Os`,
`-Oz` or `-Ofast`) or places sections itself (`-T`, `--section-start`). `--no-incremental` (`/INCREMENTAL:NO`) turns this off and
`--incremental` turns it on; see
[parse cache and incremental relinking](docs/compatibility.md#parse-cache-and-incremental-relinking).
clang's C and C++ release builds without LTO pass the linker none of these
(`-O2` goes to the compiler): add `-Wl,--no-incremental` to their link flags for
the smallest, reproducible output, and `-Wl,--incremental` to any release
build you relink often.

Prefer a command-line option where one exists. Bald reads these environment
variables:

| Variable | Effect |
|---|---|
| `BALD_CACHE` | Unset: the per-output cache `<output>.bald-cache`. `0`: no cache. A path: keep the cache there; outputs sharing a path reuse parse tables only (see [parse cache and incremental relinking](docs/compatibility.md#parse-cache-and-incremental-relinking)). |
| `BALD_PERSONALITY` | `gnu` or `lld`; see [Using it from a compiler](#using-it-from-a-compiler). |
| `BALD_THREADS` | Worker-pool size when `--threads` is absent. |
| `BALD_LTO_ADAPTER` | LLVM LTO helper path, like `--lto-adapter=PATH` (see [advanced overrides](crates/bald-wasm/LTO.md#advanced-overrides)). |
| `BALD_LARGE_PAGES` | `0` disables large pages on Windows; `1` is the default. |

Values are exact: a link refuses an empty value, a word in another case,
`BALD_THREADS=+4`, and `BALD_CACHE=on` (rather than make a cache file named
`on`), naming the variable. Unset one to take its default. Variables named
`BALD_INTERNAL_*` are for Bald's own tests and diagnostics, and may change or
go in any release.

On Windows, Bald uses large pages when the account holds *Lock pages in
memory* (`SeLockMemoryPrivilege`, granted under Local Security Policy → User
Rights Assignment, effective at next sign-in). Large links took about 30% less
time with it.

## Using Bald as a library

Supported libraries: `bald-call-graph-sort`, `bald-msvc-demangle`,
`bald-itanium-demangle`, `bald-eh-frame-read`, `bald-elf-relr`,
`bald-coff-directives`, `bald-wasm-sections`, and the linker frontends below
with their option/error crates. Other crates are internal and their APIs will
break. Every crate follows [Semantic Versioning](https://semver.org/) from
`1.0.0` and is versioned independently. Before publishing, run
`uv run --script scripts/publish-crate.py CRATE`
([release commands](scripts/README.md#publishing-a-crate)).

`bald-lib`, `bald-elf-lib`, `bald-macho-lib`, `bald-pe-lib` and `bald-wasm-lib`
expose the same synchronous `link` API. Host controls come from
`bald-link-api`; errors are `bald_error::Error`, with a stable `kind()`.

```rust,no_run
use bald_link_api::LinkOptions;
use std::num::NonZeroUsize;

let options = LinkOptions::default()
    .with_max_threads(NonZeroUsize::new(4).unwrap());
bald_elf_lib::link(&["input.o", "-o", "program"], &options)?;
# Ok::<(), bald_error::Error>(())
```

- Arguments exclude the executable name and must have response files expanded.
  `with_program("lld-link")` or `with_program("ld.lld")` selects that driver's
  conventions; universal dispatch uses `--wasm` for WebAssembly.
- `--threads` overrides `BALD_THREADS`; the per-call maximum caps both and
  LLVM backend jobs. Concurrent calls have independent budgets and can run
  inside a host Rayon pool. Bald's private Rayon fork needs no Cargo patches.
- Embedded links leave affinity and process settings alone and release
  link-owned resources before returning; LLVM libraries may stay loaded.
- Warnings keep their CLI streams; returned errors are not printed. Do not
  change the working directory or environment while links run. Concurrent
  calls must use distinct outputs, including map, PDB and cache files. There
  is no promise to preserve prior outputs after writing begins.
- GNU LTO plugins and LLVM backend command-line options must run in a separate
  process (LLVM's option parser may terminate its process): configure
  `options.with_isolated_linker("/path/to/bald-elf")`. A maximum is passed to
  the child as a fixed worker request. The fallback libLTO ThinLTO C API has no
  per-call thread control: capped embedded ThinLTO needs a matching helper or
  isolation.

## Development

`cargo build` builds everything, including the LTO helper (same SDK
prerequisites as [Installing](#installing); `scripts/windows-env.ps1` loads the
`setup-windows.ps1` SDK). Build Bald natively: cross-compiling Bald itself
requires `--no-default-features`.

Install uv, then provision the pinned Python once:

```
uv python install
scripts/test-all.sh   # project gate: tests, skip census, harnesses, fuzz build
scripts/build-release.sh -p bald # release executables land in target/release/
scripts/bench.sh      # synthetic benchmark vs system linkers
```

Tests that compare with LLD use the pinned Rust toolchain's `rust-lld` (see
`rust-toolchain.toml`), so every machine checks against the same LLD; bumping
the toolchain moves the reference. `BALD_REFERENCE_LLD` names another
`rust-lld` (LLD 23 or newer).

Standalone single-format linkers: `cargo build --release -p bald-elf` (or
`bald-macho`, `bald-pe`, `bald-wasm`). Native standalone linkers reject other
native formats.

On Linux/glibc, `bald` uses mimalloc for C/C++ allocations; explicit
`MIMALLOC_*` overrides are preserved.

See [scripts/README.md](scripts/README.md) for developer tooling,
[fuzz/corpus/README.md](fuzz/corpus/README.md) for fuzz corpora, and
[DESIGN.md](DESIGN.md) for the crate layout.
