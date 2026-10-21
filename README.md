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
| WebAssembly (experimental) | wasm32, wasm64 | See the [backend guide](crates/bald-wasm/README.md) |

The [compatibility reference](docs/compatibility.md) describes supported
options, format-specific behavior, and limitations. See
[DESIGN.md](DESIGN.md) for architecture and [BENCHMARKS.md](BENCHMARKS.md)
for measured performance and reproduction instructions.

## Installing

Bald is not published on crates.io. Install it with Cargo (Rust 1.99 or
newer) from the repository, or with `--path crates/<package>` from a checkout:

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
| `bald-lto-build` (internal tooling) | `bald-lto-build` | Builds the LTO helper (below) |

**No LLVM is needed** to build or to link objects: the build needs only Rust
and the C toolchain Rust links with. Without an LLVM development SDK the
build warns that it embeds no LTO helper. That matters only for LTO:

- ELF LTO loads the compiler's plugin, as GNU ld does: LLVMgold for clang
  (`llvm-<N>-linker-tools` on Debian and Ubuntu), `liblto_plugin` for GCC.
- WebAssembly, PE/COFF and Mach-O LTO load the compiler's libLTO and a helper
  built against the same LLVM. A build that finds a shared LLVM SDK and
  clang++ (`sudo apt-get install clang llvm-dev`, `brew install llvm`) embeds
  one. Otherwise, the first LTO link builds one into the user's cache when
  that LLVM's development files and clang++ are installed; failing that, the
  error gives the `bald-lto-build --llvm-config ... --install-dir ...`
  command to run (install it with `cargo install --locked --git
  https://github.com/kevinheavey/bald bald-lto-build`). Mach-O without a
  helper uses libLTO alone, as Xcode's ld does. See
  [LTO.md](crates/bald-wasm/LTO.md).

`bald` and the standalone native linkers are dynamically linked and load
LLVM libraries and GNU linker plugins in their own processes.

**Using it from a compiler.** Give the linker's absolute path:

| Compiler and target | Option |
|---|---|
| clang: ELF, Mach-O, MinGW | `--ld-path=/path/to/bald` (or `bald-elf`, `bald-macho`, `bald-pe`) |
| clang: WebAssembly | `-fuse-ld=/path/to/bald-wasm` (or `bald`); its Wasm driver ignores `--ld-path` |
| clang: MSVC (`*-windows-msvc`) | `-fuse-ld=lld -B<dir>`, where `<dir>/lld-link` is a symbolic link to `bald-pe` or `bald` |
| gcc: ELF | `-B<dir>`, where `<dir>/ld` is a symbolic link to `bald` or `bald-elf` (or `-fuse-ld=lld -B<dir>` with `<dir>/ld.lld`) |

Putting a symbolic link on `PATH` is not enough for clang: it prefers the
`lld-link` or `wasm-ld` installed beside itself. A cross MinGW gcc usually runs its configured `ld` by absolute path,
ignoring `-B`; use clang's `--target=x86_64-w64-mingw32 --ld-path=...`.

The program name chooses the command-line conventions. Under its own name or
as `ld`, bald follows GNU ld (and ld64 for Mach-O inputs). Run through a
symbolic link named `ld.lld`, `ld64.lld`, `lld-link` (or `link`) or
`wasm-ld`, it takes that LLD driver's options and follows LLD 23 where the
linkers differ, as [the compatibility reference](docs/compatibility.md)
describes: `ld.lld` for `bald` and `bald-elf`, `ld64.lld` for `bald` and
`bald-macho`, `lld-link` for `bald` and `bald-pe`, and `wasm-ld` for `bald`
and `bald-wasm`. The native linkers' `--version` reports "compatible with GNU
linkers", which build systems look for.

## Usage

```
bald -o <output> [-e <entry>] [-L <dir>] [-l <name>] [--stats] <objects/archives>...
```

`--stats` prints per-phase wall times to stderr.

Environment variables are documented in [ENVIRONMENT.md](ENVIRONMENT.md).

On Windows, Bald allocates large pages when the account holds the *Lock pages
in memory* right (`SeLockMemoryPrivilege`). Large links (Clang, LLD, Blender)
took about 30% less time with it in our measurements; small links gain less.
An administrator grants it under Local Security Policy → Local Policies → User
Rights Assignment (or through Group Policy); it takes effect at the next
sign-in. Without it, or when memory is too fragmented to supply large pages,
Bald uses ordinary pages.

## Using Bald as a library

The supported utility libraries are `bald-call-graph-sort`, `bald-msvc-demangle`,
`bald-itanium-demangle`, `bald-eh-frame-read`, `bald-elf-relr`,
`bald-coff-directives` and `bald-wasm-sections`. The linker frontends below and
their public option/error crates are also supported. Other Bald crates are
implementation details: external use is unsupported and their APIs will break.

Every first-party crate starts publishing at `1.0.0` and follows
[Semantic Versioning](https://semver.org/), including internal crates. Breaking
API changes require a major version bump, backward-compatible additions a minor
bump, and backward-compatible bug fixes a patch bump. Internal status describes
the support commitment; the same compatibility rules apply to its releases.
Each crate owns its version in its `Cargo.toml` and advances independently.
Version changes are assessed per crate against its externally visible API;
only crates with a new release are bumped and published.

Before publishing a library crate, run
`uv run --script scripts/publish-crate.py CRATE`. This checks its API against the
registry baseline with `cargo-semver-checks` and dry-runs Cargo publishing.
The first `1.0.0` release establishes the baseline. See the
[release commands](scripts/README.md#publishing-a-crate).

`bald-lib`, `bald-elf-lib`, `bald-macho-lib`, `bald-pe-lib` and `bald-wasm-lib`
expose the same synchronous `link` API. Host controls come from
`bald-link-api`; errors are
`bald_error::Error`, with a stable `kind()` and a descriptive message.
Depend on the `-lib` package for embedding; the corresponding package without
that suffix contains the command-line tool. The libraries do not select the
CLI allocator or process wrapper, and need no feature flags for embedding.
`bald-lto-build` and `bald-lto-build-lib` are internal build and packaging tools;
neither has a supported external API or CLI contract.

```rust,no_run
use bald_link_api::LinkOptions;
use std::num::NonZeroUsize;

let options = LinkOptions::default()
    .with_max_threads(NonZeroUsize::new(4).unwrap());
bald_elf_lib::link(&["input.o", "-o", "program"], &options)?;
# Ok::<(), bald_error::Error>(())
```

Arguments exclude the executable name and must already have response files
expanded. `with_program("lld-link")` or `with_program("ld.lld")` selects that
driver's conventions. Universal dispatch uses `--wasm` (or a Wasm invocation
name) for WebAssembly; the dedicated frontends select their own formats.

Automatic workload-based pool sizing remains enabled. `--threads` overrides
`RAYON_NUM_THREADS`; the optional per-call maximum caps both automatic and
explicit pool widths and supported LLVM backend jobs. Concurrent calls have
independent budgets. Embedded links omit overlapping output prepopulation,
leave the caller's affinity and process settings alone, and release their
link-owned resources before returning. They can run inside a host Rayon pool.
Bald's private Rayon fork is a direct dependency; consumers need no Cargo
patches and can use upstream Rayon independently.
LLVM runtime libraries and their immutable option registries may remain loaded.

Warnings and requested help/reports retain their CLI streams; returned errors
are not printed automatically. Relative paths use the host's working directory;
do not change it or the process environment while links are running. Concurrent
calls must use distinct output artifacts, including map, PDB and cache files.
Output replacement and failure behavior follow the CLI, including in-place
incremental updates; there is no promise to preserve all prior outputs after
writing begins, or of crash durability when the call returns.

GNU LTO plugins must run in a dedicated process: configure
`options.with_isolated_linker("/path/to/bald-elf")` (or the appropriate Bald
executable) to run the entire invocation there. LLVM backend command-line
options also require isolation because LLVM's option parser may terminate its
process. Ordinary LLVM LTO remains available in process with scoped compiler
objects. The maximum bounds Bald's scheduling requests; external plugins can
have additional resource controls of their own. Missing helpers and child
failures return errors to the embedding application.
For isolated calls, a maximum is passed as a fixed child worker request
(preserving smaller explicit requests); the child otherwise uses CLI sizing.
The fallback libLTO ThinLTO C API has no per-call thread control: capped
embedded ThinLTO needs a matching LLVM helper or an isolated invocation.

## Development

`cargo build` builds all Bald code from source, including the LLVM LTO helper
that Wasm, PE and Mach-O LTO use. To embed that helper, install a shared LLVM
development SDK with a C++17 compiler first:

- Debian/Ubuntu: `sudo apt-get install clang llvm-dev`.
- macOS: `brew install llvm` (Cargo also detects Homebrew's keg-only LLVM).
- Windows: run `scripts/setup-windows.ps1`, then load `scripts/windows-env.ps1`.
  The standard LLVM installer alone does not expose the shared runtime required
  by our helper; setup builds a suitable SDK.

Set `LLVM_CONFIG=/path/to/llvm-config` to select an SDK and `CXX=/path/to/clang++`
to override its compiler. Without an SDK, or with one the helper cannot be
built against (a static LLVM such as LLVM's release archives, or no clang++),
the build warns and embeds no helper; ELF LTO, which loads the compiler's
plugin, is unaffected. Setting `LLVM_CONFIG` or `CXX` makes such a failure an
error with installation instructions instead. Cargo compiles the helper automatically and embeds
it in the linker; no separate helper build command is needed. LLVM's shared
libraries remain runtime dependencies. Build Bald natively on its host; it can
still link programs for other supported targets. A cross build (or a
`cargo check --target` for another host) embeds no helper and warns; that
Bald finds an installed helper or takes `--lto-adapter`.

Python, CMake and Ninja are not required by `cargo build` against an installed
SDK. Building LLVM itself and running the broader developer tooling have
additional requirements.

Install uv, then provision the pinned Python once (developer tooling never
uses the system interpreter):

```
uv python install
```

```
scripts/test-all.sh   # project gate: tests, skip census, harnesses, fuzz build
scripts/build-release.sh -p bald # release executables land in target/release/
scripts/bench.sh      # synthetic benchmark vs system linkers
```

Where a test compares Bald with LLD, the reference is the pinned Rust
toolchain's `rust-lld` (see `rust-toolchain.toml`), run as `ld.lld`,
`lld-link`, `wasm-ld` or `ld64.lld`. Every machine and CI job therefore checks
against the same LLD release, and no host LLD is needed. Bumping the toolchain
moves the reference: tests whose expectations change with the new LLD are
updated to it. `BALD_REFERENCE_LLD` names another `rust-lld` (LLD 23 or newer).
`crates/bald-test-support-lld` and `scripts/reference_lld.py` resolve it.

`bald` detects the native input format and also supports `--wasm`. For a
standalone linker with only one format's linking pipeline, build its package:

```
cargo build --release -p bald-elf
cargo build --release -p bald-macho
cargo build --release -p bald-pe
cargo build --release -p bald-wasm
```

Each package produces the executable of the same name. Native standalone
linkers reject another native input format; their supported CPU architectures
and host platforms are the same as the corresponding backend in `bald`.

See [scripts/README.md](scripts/README.md) for the developer-tooling catalog
and [fuzz/corpus/README.md](fuzz/corpus/README.md) for the coverage-guided
parser corpora and their content-addressed filenames.

Cargo installs one universal linker executable, `bald`. It uses the dynamic
runtime for both ordinary object links and LTO, loading LLVM libraries and
GNU linker plugins in the same process. No companion executable is required.
On Linux/glibc, `bald` uses pinned mimalloc 2.3.2 for C/C++ allocations;
its arenas commit pages on demand. Explicit `MIMALLOC_*` overrides are preserved.
Compact RELR relocations are enabled when the build-time runtime probe
confirms host support. Do not force `-C target-feature=+crt-static` when
shared plugins are needed: static glibc cannot safely load LLVM's dynamic
thread-local storage.
The standalone `bald-wasm` still offers its adjacent `bald-wasm-lto` host
when a link loads LLVM; native-object links run in the regular frontend.
See [WebAssembly setup](crates/bald-wasm/README.md#use).

The project is a cargo workspace of small crates, so release builds
parallelize codegen and an edit recompiles only its crate and dependents.
`crates/bald` dispatches to the format frontends and owns the integration tests.
`bald-native-runtime`, `bald-native-process`, and `bald-native-types` share
invocation setup, process cleanup, and frontend capabilities. The ELF and
Mach-O format definitions live in `bald-elf-types` and `bald-macho-types`. The ELF
pipeline flows through the crate families elf → args/input → resolve → gc →
layout-{types,bin,dyn} + reloc + eh-frame → layout → output-{apply,dyn} →
output; the Mach-O and PE backends mirror it under `crates/bald-macho-*` and
`crates/bald-pe-*`. See [DESIGN.md](DESIGN.md).
