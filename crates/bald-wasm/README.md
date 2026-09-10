# Initial wasm32 linker

`bald-wasm` links LLVM wasm32 relocatable objects into core WebAssembly modules.
It implements linking itself; it does not invoke LLD. The same backend is
available through `bald --wasm` and `bald -m wasm32`, on any host that builds bald.
The first release is experimental and intentionally has a narrower contract
than `wasm-ld`.

## Use

```sh
cargo build --release -p bald-wasm
clang --target=wasm32-unknown-unknown -O2 -c example.c -o example.o
target/release/bald-wasm --no-entry --export=answer example.o -o example.wasm
```

Clang can invoke the standalone linker directly:

```sh
clang --target=wasm32-unknown-unknown -nostdlib \
  -fuse-ld="$PWD/target/release/bald-wasm" \
  -Wl,--no-entry -Wl,--export=answer example.c -o example.wasm
```

The default entry is `_start`; it is exported, not installed as a Wasm start
section. `--no-entry` builds a module without that entry requirement. The host
calls exported functions (or a WASI runtime calls `_start`). Linear memory is
exported as `memory`. Data starts at address 1024 and the default stack is 64 KiB.
`-z stack-size=BYTES`, `--initial-memory=BYTES`, and `--max-memory=BYTES` configure
memory bounds. Stack size must be a multiple of 16, and memory sizes a multiple
of 64 KiB. Unresolved function imports require `--allow-undefined`, except those
explicitly assigned a non-`env` import module by the compiler, such as WASI calls.
Unresolved data and unsupported globals remain errors.

## Supported scope

- Function type merging, cross-object function calls, strong/weak/local symbols,
  signature checks, explicit imports, compiler export names, `--export` and
  `--export-all`.
- Active data segments, alignment, data addresses and addends, stack pointer,
  `__heap_base` and `__data_end` references, function-pointer tables, and the
  wasm32 relocations numbered 0–7 and 20 in the linking convention.
- Reachability-based function/data collection (default), `--no-gc-sections`,
  retained symbols/segments, and constructor dispatch in priority order.
- GNU/BSD regular archives, long member names, transitive lazy member selection,
  `--whole-archive`, `-L`, `-l`, and the shared GNU response-file reader.
- Target feature conflict checking, output validation with `wasmparser`, and
  atomic output publication. Failed links preserve an existing output file.

Constructors currently require the program to reference `__wasm_call_ctors`, or
an explicit `--export=__wasm_call_ctors` followed by a host call to that dispatcher.
Automatic constructor wrappers around exported functions are not implemented;
links that would need them fail explicitly.

## Limits

COMDAT groups, undefined weak functions, common/TLS/absolute symbols, defined
Wasm globals, imported globals other than `__stack_pointer`, memory64, threads,
exception tags, passive data segments, relocatable output, dynamic linking, and
LLVM bitcode/LTO are not implemented. Thin archives are not implemented. Archive
members are parsed eagerly, even though selection and emission are lazy; an
unsupported member currently rejects its archive even when unselected.

Debug information and other custom sections are stripped, except merged target
features. `--strip-all`/`--strip-debug` are accepted, but retaining debug information
is not yet an option. LEB relocation slots remain padded; there is no relocation
compression or identical-code folding. Unsupported command-line options fail.

This supports small freestanding C programs and directly imported WASI APIs;
it is not a claim that arbitrary WASI libc, Emscripten, C++, or Rust projects link.

## Validation and measurements

```sh
cargo test -p bald-wasm
cargo clippy -p bald-wasm --all-targets -- -D warnings
python3 scripts/test-wasm.py target/release/bald-wasm
# After building bald, exercise its dispatch path too:
BALD_WASM_ARGS=--wasm python3 scripts/test-wasm.py target/ci-test/bald
python3 scripts/bench-wasm-instructions.py \
  --output /tmp/wasm-instructions.json
```

Integration tests require Clang, LLVM ar, wasm-ld, and Node. They compare executable
behavior against LLD, include an actual WASI program, and exercise malformed
inputs and preservation of previous output. CI runs both CLI entry points.
The benchmark measures whole-process user instructions on deterministic live
call chains with dead functions, alternates the two linkers, and records counter
scheduling percentages. It uses fresh outputs and warm input caches; startup
cost is included. These are synthetic instruction counts, not wall-time speed
claims or evidence of broad workload coverage.

Format reference: [WebAssembly linking conventions](https://github.com/WebAssembly/tool-conventions/blob/main/Linking.md).
