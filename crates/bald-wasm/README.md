# WebAssembly linker

`bald-wasm` links LLVM wasm32 and wasm64 relocatable objects into core
WebAssembly modules. It implements linking itself and does not invoke LLD. The
universal `bald` command detects WebAssembly objects. Use `bald-wasm`,
`bald -m wasm32` or `bald -m wasm64` to select the backend explicitly.

Bald follows the current `wasm-ld` release (wasm-ld 23); older releases are
not a target.

- [PARITY.md](PARITY.md): implemented features, remaining gaps and evidence.
- [LTO.md](LTO.md): LLVM helpers, backend selection and toolchain packages.
- [TESTING.md](TESTING.md): differential, runtime, malformed-input and package tests.
- [Benchmark guide](../../scripts/WASM-BENCHMARKS.md): the standard scorecard.
- [WebAssembly linking conventions](https://github.com/WebAssembly/tool-conventions/blob/main/Linking.md).

## Use

```sh
cargo build --release -p bald-wasm
clang --target=wasm32-unknown-unknown -O2 -c example.c -o example.o
target/release/bald-wasm --no-entry --export=answer example.o -o example.wasm
```

Clang can invoke the linker directly:

```sh
clang --target=wasm32-unknown-unknown -nostdlib \
  -fuse-ld="$PWD/target/release/bald-wasm" \
  -Wl,--no-entry -Wl,--export=answer example.c -o example.wasm
```

`bald-wasm --help` lists the ordinary link options. Advanced LTO runtime
and helper overrides are documented in [LTO.md](LTO.md#advanced-overrides).

On Linux/glibc, Cargo also builds `bald-wasm-lto`; keep it beside
`bald-wasm` when installing manually. The frontend still works without it.

### memory64

Compile with `--target=wasm64-unknown-unknown`. The standalone linker infers
the width from its objects; `-m wasm64` makes it explicit and checks the
inputs.

## Linker threads

`--threads=N` and `--no-threads` override `BALD_THREADS`.

## Relocatable output

`-r` / `--relocatable` combines objects into another LLVM object. bald and
wasm-ld partial outputs can be mixed across link stages.

```sh
target/release/bald-wasm -r first.o second.o -o combined.o
target/release/bald-wasm --no-entry --export=answer combined.o third.o -o app.wasm
```

## Shared libraries and PIE

`--shared` emits position-independent side modules and `--pie` a dynamic main
executable, for either width. Compile inputs with `-fPIC`. Dynamic TLS
requires `--shared-memory`.

```sh
clang --target=wasm32-unknown-unknown -fPIC -fvisibility=default -c library.c -o library.o
target/release/bald-wasm --shared library.o -o library.wasm
target/release/bald-wasm --shared consumer.o -L libraries -lprovider -o consumer.so
target/release/bald-wasm --pie main.o -L libraries -lprovider -o main.wasm
```

Library inputs (other `dylink.0` modules) require `--shared` or `--pie`.

## Relinks

Under `--incremental`, or when `BALD_CACHE` names a cache file, a link
records the files it read and the `-l` candidates it passed over in
`<output>.bald-cache.d/<name>.bald-cache` (or the named file); `BALD_CACHE=0` turns it off. Other
links keep no cache. When the next link has the same command line and linker
binary and none of those changed, the output is left as it is, or changed
function bodies and data payloads are patched into it in place. Links that
write other reports or side files (`--print-map`, `--trace`, `--trace-symbol`,
`--why-extract`, `--print-gc-sections`, `--verbose`, `--time-trace`,
`--reproduce`, `--lto-obj-path`, `--build-id=uuid`), links that warned, and
links with bitcode inputs always run. `--stats` says which way a relink went
and why.

`--dependency-file=FILE` writes a Make rule for the output and its inputs.
Null relinks and in-place patches can recreate it from the cached input list.

An `--incremental` image (not `-r`, PIC, `--emit-relocs` or `--Map`) pads
each body with `nop`s and carries zero-filled `bald.room` custom sections.
When only rustc codegen units (`*.rcgu.o`) changed, an `--incremental` relink
behaves as a full link but is not its image.

## LTO

Full and ThinLTO use automatically discovered libLTO and a matching helper,
or the pair supplied by a packaged toolchain. Use the compiler's usual LTO
flags; no Bald-specific selection flags are needed for an ordinary build.
The LLVM runtime must be installed; see [LTO.md](LTO.md) for prerequisites,
packaging and advanced troubleshooting overrides. Packages record the
helper's SHA-256, which checks consistency, not provenance.

## Object contract

Unsupported input semantics fail explicitly. Identical-code folding is not
offered, since wasm-ld has no such option.

### GC and typed-reference objects

Native GC objects go beyond wasm-ld 23's input contract. The
linker accepts function, struct and array types, explicit subtypes, recursive
groups, and nullable and non-null references. Function, global, tag and table
compatibility uses structural type identity; equal object-local indices do
not imply equal types.

Code must carry a padded `R_WASM_TYPE_INDEX_LEB` relocation for
**every** concrete type index (typed locals, block/select types, `ref.null`,
casts, `call_ref`, struct/array instructions); a missing one is an error.
`ref.func` uses a function-index relocation. Global initializers support
`ref.null`, `ref.func`, struct/array construction and scalar GC conversions.

There is no GC-capable bitcode compiler path, final modules are not accepted
as inputs, and shared/PIE objects follow the existing loader ABI.

**Passive data.** `array.new_data`, `array.init_data`, `memory.init` and
`data.drop` may reference literal passive data segments. Segment indices must
be plain unsigned LEBs (any valid width) without overlapping relocations. These
segments are always retained and cannot carry address symbols, relocations,
TLS, string-pooling flags or COMDAT membership. Runtime references to active
segments are rejected.

**Passive elements.** `array.new_elem`, `array.init_elem`, `table.init` and
`elem.drop` may reference passive element segments, in expression or legacy
function-index form. `table.init` also needs a padded
`R_WASM_TABLE_NUMBER_LEB` relocation. Passive elements and their function and
global targets are always retained. Active and declarative elements cannot be
referenced by index. Initializers may use function and typed-null references,
immutable global references, struct/array construction, scalar and SIMD
constants, extended integer arithmetic, i31 construction and extern/any
conversions; invalid indices and non-constant instructions are rejected.
Expression typing, mutability and function bodies are left to external
validators.

Use `-r`, not `--emit-relocs`, to keep object metadata for objects with GC
passive data or elements. When remapped segment indices need wider operands,
retained DWARF is rejected and requires `--strip-debug`.

Shared-everything types, custom descriptors and exact references,
continuation types, and exact function exports of shared libraries are
rejected.

## Validation

Linking checks input bounds, linking metadata, symbols, cross-object types,
features, relocation widths and values, and every index it remaps. It does not
type-check copied function bodies or shared-library code.
