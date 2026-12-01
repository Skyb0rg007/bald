# Bald

<img src="assets/bald-logo.jpg" alt="Bald logo" width="200">

Bald is the world's fastest linker for ELF, Mach-O, PE/COFF, and WebAssembly. It achieves superior performance by:

1. Supporting incremental linking.
2. Being significantly faster than competitors even when incremental linking is disabled.

## Cold link benchmarks

| Format | Bald speedup | Benchmark |
| --- | --- | --- |
| ELF | **2.0×** vs Mold, **1.6×** vs Wild | [8 workloads](BENCHMARKS.md#elf-canonical-scorecard) |
| Mach-O | **1.8×** vs Apple `ld`, **3.0×** vs `ld64.lld` | [14 macOS links](BENCHMARKS.md#mach-o) |
| PE/COFF | **1.3×** vs RAD, **1.8×** vs LLD | [6 Windows applications](BENCHMARKS.md#pecoff-windows) |
| WebAssembly | **4.28×** vs LLD, **1.43×** vs Wild | [49 workloads vs LLD and 35 vs Wild, at 8 threads](BENCHMARKS.md#webassembly-and-many-core) |

These results were measured natively i.e. Mach-O was benchmarked on macOS and PE was benchmarked on Windows Server.

Headline results for a linker leave out a lot of variance across workloads. But on every workload benchmarked so far, Bald is significantly faster than the competition.

## Installation

### npm

```sh
npm install -g --allow-scripts=@bald-linker/bald @bald-linker/bald
```

Installation requires Node.js 22 or newer.

If you are only linking a particular format (eg ELF) you can install a smaller binary:

| Package | Command | Format |
| --- | --- | --- |
| `@bald-linker/bald-elf` | `bald-elf` | ELF |
| `@bald-linker/bald-macho` | `bald-macho` | Mach-O |
| `@bald-linker/bald-pe` | `bald-pe` | PE/COFF |
| `@bald-linker/bald-wasm` | `bald-wasm` | WebAssembly |


### Build from source


```sh
cargo install --locked --git https://github.com/kevinheavey/bald bald
```

 The full `bald` build needs a
shared LLVM development SDK and a compatible C++17 compiler (if you don't want LTO you can install with --no-default-features).

| Platform | LLVM setup |
| --- | --- |
| Debian or Ubuntu | Install `clang` and `llvm-dev`. |
| macOS | Run `brew install llvm`. |
| Windows | Install the MSYS2 CLANG64 packages `mingw-w64-clang-x86_64-clang` and `mingw-w64-clang-x86_64-llvm`. Set `LLVM_CONFIG` to the SDK's `llvm-config.exe` when running Cargo. |

See [LTO build and runtime requirements](crates/bald-wasm/LTO.md#build-time-and-runtime-requirements)
for details.

For a single-format build, replace the Cargo package name `bald` with
`bald-elf`, `bald-macho`, `bald-pe`, or `bald-wasm`.

## Using Bald from a compiler

### Clang and GCC

| Compiler and target | How to select Bald |
| --- | --- |
| Clang targeting ELF, Mach-O, or MinGW | Use `--ld-path=/path/to/bald`. |
| Clang targeting WebAssembly | Use `-fuse-ld=/path/to/bald-wasm` (or point it at `bald`). |
| Clang targeting MSVC | Use `-fuse-ld=lld -B<dir>`, with `lld-link` in that directory pointing to `bald-pe` or `bald`. |
| GCC targeting ELF | Use `-B<dir>`, with `ld` in that directory pointing to `bald-elf` or `bald`. |

For ELF, Bald follows LLD's behavior by default. Pass
`-Wl,--personality=gnu` through the compiler driver to select GNU ld behavior.

### Cargo

Make your `.cargo/config.toml` look something like this:

```toml
[target.'cfg(any(target_os = "linux", target_os = "macos"))']
linker = "clang"
rustflags = ["-C", "link-arg=--ld-path=/path/to/bald"]

# Windows only
[target.x86_64-pc-windows-msvc]
linker = "C:/tools/bald/lld-link.exe"
```

On Windows, use a copy of `bald.exe` or `bald-pe.exe` named `lld-link.exe`.
Run `cargo build` in Visual Studio Developer PowerShell to pick up the MSVC
and Windows SDK libraries.

Other languages such as Go are also supported.

The following section describes how to use Bald directly from the command line, but it still contains relevant information (e.g. incremental linking settings) for those using Bald from a compiler.

## Using Bald from the command line

For direct linking, run `bald [options] <input>...`. Use `bald --help` for
common options or `bald --help-all` for detailed help. Bald detects
the input format, including WebAssembly. Pass `--stats` to print link timings.

To select a driver explicitly, put `-flavor` first: `gnu` for ELF or MinGW,
`darwin` for Mach-O, `link` for PE/COFF, or `wasm` for WebAssembly.
For example, `bald -flavor link --help` shows the Windows driver's options.
For ELF, `--personality=gnu|lld` selects compatibility behavior within that
format; it does not select an output format. Bald's cache, threading,
incremental, and reporting options preserve the selected driver.

Use `--incremental` to enable the layout for patching a previous link, or
`--no-incremental` to disable it. The default depends on the selected
driver and debug and optimization options. Use `--cache=0` to disable the
relink cache, including reusing the output of an unchanged link.
See the [incremental linking settings](clanker-docs/compatibility.md#incremental-layout)
for details.

Use `-o -` (or `/out:-` with the COFF driver) to write the linked image to
standard output. When streaming the image, send link maps and other text
reports to a named file. `--stats` writes to standard error.

Below is a table of env vars and command line options read by Bald:

| Variable | Option | Effect |
|---|---|---|
| `BALD_CACHE` | `--cache=0\|PATH` | Where the link cache goes; `0` turns it off. |
| `BALD_INCREMENTAL` | `--incremental` (`1`), `--no-incremental` (`0`) | Incremental layout on or off. |
| `BALD_PERSONALITY` | `--personality=gnu\|lld` | Which linker's behaviour to follow; see [Using it from a compiler](#using-bald-from-a-compiler). |
| `BALD_THREADS` | `--threads=N` | Worker limit, from 1 to 4096; the command line overrides the variable. |
| `BALD_LTO_ADAPTER` | `--lto-adapter=PATH` | The LLVM LTO helper; see [advanced overrides](crates/bald-wasm/LTO.md#advanced-overrides). |
| `BALD_LARGE_PAGES` | none | `0` turns off large pages on Windows. |

Variables named `BALD_INTERNAL_*` are for Bald's own tests and may change in
any release.

## Supported formats

| Format | Targets |
| --- | --- |
| ELF | x86-64, i386, AArch64, ARM, RISC-V, LoongArch, PowerPC, s390x, m68k, SPARC V9, and SuperH SH-4 |
| Mach-O | arm64 and x86-64 |
| PE/COFF | x86-64, i386, and ARM64 |
| WebAssembly | wasm32 and wasm64 |

The [compatibility reference](clanker-docs/compatibility.md) lists the
supported variants and limitations for each target.

## Using Bald as a library

Rust applications can link ELF, Mach-O, PE/COFF, or WebAssembly with a typed
request through `bald-lib`. The request selects the target, names the output,
and lists the inputs in link order.

```rust
use bald_lib::{ElfOptions, Error, LinkInput, LinkOptions, LinkRequest, LinkTarget};

fn link_program() -> Result<(), Error> {
    let request = LinkRequest::new(
        "program",
        LinkTarget::Elf(ElfOptions::default()),
        [LinkInput::File("input.o".into())],
    );
    bald_lib::link(&request, &LinkOptions::default())
}
```

## Development

See the [developer scripts](scripts/README.md) for setup, builds, tests, and
benchmarks, and the [npm packaging guide](npm/README.md) for release tooling.
