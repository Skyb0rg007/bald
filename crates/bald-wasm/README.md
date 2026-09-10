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

Archive expansion uses bald's existing local worker-pool sizing and archive
fan-out policy. `--threads=N` / `--no-threads` override `RAYON_NUM_THREADS`.
The pool is created only for archive inputs; Wasm resolution and layout remain
serial. These flags control linker workers, not WebAssembly application threads.

## Supported scope

- Function type merging, cross-object function calls, strong/weak/local symbols,
  signature checks, explicit imports, compiler export names, `--export` and
  `--export-all`.
- Active data segments, alignment, data addresses and addends, stack pointer,
  `__heap_base` and `__data_end` references, function-pointer tables, and the
  wasm32 relocations numbered 0–7 and 20 in the linking convention.
- Reachability-based function/data collection (default), `--no-gc-sections`,
  retained symbols/segments, and constructor dispatch in priority order.
- GNU/BSD regular archives and GNU thin archives, long member names, transitive lazy member selection,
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
LLVM bitcode/LTO are not implemented. Archive
members are parsed eagerly, even though selection and emission are lazy; an
unsupported member currently rejects its archive even when unselected.

Debug information and other custom sections are stripped, except merged target
features. `--strip-all`/`--strip-debug` are accepted, but retaining debug information
is not yet an option. LEB relocation slots remain padded; there is no relocation
compression or identical-code folding. Unsupported command-line options fail.

This supports small freestanding C programs and directly imported WASI APIs;
it is not a claim that arbitrary WASI libc, Emscripten, C++, or Rust projects link.

## Shared implementation

The backend reuses `bald-binary-read` for bounds checks and LEB decoding,
`bald-binary-write` for unsigned/signed LEB encoding, and `bald-arithmetic` for
checked alignment. Wasm's five-byte integer-width restriction remains in its
format adapter. The signed writer is also used by Mach-O dyld metadata.

`bald-name-table` interns function-type byte signatures, retaining full-byte
collision checks and allocating storage only on an interning miss. Input loading
and lifetime ownership use `bald-input-load` and `bald-input-storage`. Function
bodies, data payloads, and input type signatures borrow from that storage instead
of being copied during parsing; relocation writes still use an output-owned
buffer. The complete
`bald-input-archive` parser handles member names and thin-member loading, under
`bald-pool` and the existing archive scheduling policy. `bald-response` continues
to own command-line and response-file expansion.

Wasm symbol precedence, reachability, index remapping and output sections remain
format-specific. Input caching is disabled; using the shared input context does
not enable incremental linking. The existing native output writer can expose a
partially written output during publication, so Wasm retains its atomic temporary
file publication instead of changing that contract for the sake of reuse.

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
