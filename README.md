# bald

Bald is a linker for ELF, Mach-O, PE/COFF, and WebAssembly, with parallel
linking and incremental relink support.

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
| `bald` | `bald` and its companion `bald-dynamic` | ELF, Mach-O, PE/COFF and WebAssembly (`--wasm`) |
| `bald-elf` | `bald-elf` | ELF |
| `bald-macho` | `bald-macho` | Mach-O |
| `bald-pe` | `bald-pe` | PE/COFF |
| `bald-wasm` | `bald-wasm` and `bald-wasm-lto` | WebAssembly |
| `bald-lto-build` | `bald-lto-build` | Builds the LTO helper (below) |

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

On x86-64 GNU/Linux, a release `bald` is a static PIE and hands GNU linker
plugins (LLVMgold, GCC's LTO plugin) to `bald-dynamic`, which must stay in the
same directory; `cargo install` puts both there. The standalone linkers are
dynamically linked and load plugins themselves.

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

Cargo release builds, including `cargo install`, automatically build
`bald` as static PIE on native x86-64 GNU/Linux when the static glibc SDK and
runtime probes succeed. This can reduce startup work for native object links while preserving
address randomization. Cargo installs `bald` and `bald-dynamic` together in
one command. For manual distribution, install `bald-dynamic` beside `bald`:
GNU linker plugins (including GCC and LLVMgold) and LLVM libraries are handed
to that companion with the original arguments, because static glibc cannot safely load LLVM's
dynamic thread-local storage. Normal object links stay in the static process.
The companion handoff adds another process startup, which can slow small LTO
links. For builds that use LTO, invoking `bald-dynamic` directly avoids that
handoff; both executables are installed by the same Cargo command.
On Linux/glibc the plugin hosts use pinned mimalloc 2.3.2 for C/C++ allocations.
Parallel LTO hosts commit arena pages on demand; explicitly serial Wasm LTO
uses eager commitment for lower latency. Explicit `MIMALLOC_*` overrides are
preserved. LLVM's optimizer settings stay the same. `bald-wasm` also offers its adjacent
`bald-wasm-lto` host when a link loads LLVM; native-object links run in the
regular frontend. See [WebAssembly setup](crates/bald-wasm/README.md#use).
Other hosts, debug builds and installations without a working static SDK
retain their dynamic runtime defaults. Set `BALD_DYNAMIC_RUNTIME=1` during
the build to explicitly select the dynamic runtime. Compact RELR relocations
are enabled when the build-time runtime probe confirms host support.
Avoid globally forcing `-C target-feature=+crt-static`: that makes the companion
static too, so it cannot load shared plugins. Bald already selects static PIE
for its primary executable automatically; a forced-static companion reports
an error when a plugin is requested.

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
