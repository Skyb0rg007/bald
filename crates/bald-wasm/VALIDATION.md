# Wasm linker validation boundary

The linker must consume its input safely, implement the linking ABI, and
produce valid output from valid supported objects. It does not prove that each
copied function is a valid WebAssembly program; that belongs to external
validators, runtimes and tests. Linking malformed bytecode successfully does
not promise that it executes.

The [object linking conventions](https://github.com/WebAssembly/tool-conventions/blob/main/Linking.md#overview)
are designed so that linking needs no disassembly, and condition output
guarantees on valid input objects.
[LLD](https://lld.llvm.org/WebAssembly.html#function-signatures) checks
signatures at link time and emits typed trap stubs, and LLVM's
[object reader](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Object/WasmObjectFile.cpp)
frames function bodies without type-checking them. Bald follows that boundary;
it does not reproduce LLD's acceptance decisions or failures on malformed
input.

## Checks performed while linking

| Responsibility | Where and why |
| --- | --- |
| Safe reads, bounded lengths/counts, integer overflow, string decoding | `bald-wasm-binary`, `bald-wasm-parse`, archive readers. Every consumed byte range and index is checked independently of later validation. |
| Object/linking metadata and supported format | `bald-wasm-parse`: module header, linking version, symbols, section/body framing, function/code counts, data metadata, constructors and COMDATs. Semantics bald cannot implement are rejected. |
| Relocation target, symbol kind, index, width, padding and chunk bounds | `bald-wasm-input-relocs`; `bald-wasm-patch` checks computed values and overflow. A type-correct module does not prove its linking metadata correct. |
| Symbol resolution and cross-object compatibility | `bald-wasm-select`, `bald-wasm-imports`, `bald-wasm-gc`, `bald-wasm-tables`: function signatures, globals, tags, tables, weak/strong selection, duplicates, imports/exports and typed trap recovery. |
| ABI and feature compatibility | `bald-wasm-features` and memory/table layout: memory32/64, table widths, shared memory/TLS, allowed/used/disallowed features (no `=` required prefix, as in current wasm-ld) and layout limits. |
| Type identity and remapping | `bald-wasm-types`, `bald-wasm-rec-types`, `bald-wasm-type-check`: recursive groups, type kinds, references, canonical identity and the subtype relationships linking depends on. |
| Expressions and operands bald transforms | Initializers, GC/typed-reference type relocations, passive data/element indices, relocation compression. Bald decodes what each transform needs and copies other instruction bytes unchanged. |
| Generated output | Layout, index maps, imports/exports, synthetic functions and relocation application, checked during construction and verified independently in tests. |
| Atomic publication and diagnostics | Failed links, including those failed by `--fatal-warnings`, preserve existing output regardless of validation settings. |

Recursive GC types and passive-segment transformations go beyond what LLVM 23
objects use. The selective operator scan in `bald-wasm-code-relocs` finds
references whose indices or liveness change; that is linking work, not
function validation.

Some malformed-input policies, such as rejecting overlapping relocations, are
stricter than LLD. Each is a deliberate defensive choice, not a claim about
what every linker must do. An out-of-range unsigned memory offset
(`R_WASM_MEMORY_ADDR_LEB`/`LEB64`) stays a link error even where a reference
linker truncates, as does a memory64 address too wide for a 32-bit field.
Otherwise signed and fixed-width address fields wrap modulo the address width,
as in wasm-ld, because compilers fold negative offsets such as `arr-1200` into
them.

## Outside the linker's remit

Operand-stack and block result types, branch depths, local initialization and
indices, and other per-instruction semantic constraints are not checked in
bytes the linker only copies. Shared-library code bodies are not validated when
only the interface is consumed. An unknown or malformed instruction is still
rejected when an enabled transformation has to decode it.

The shared-library reader (`bald-wasm-dso`) checks export indices in every
namespace, duplicate export names, section order and uniqueness,
function/code counts, function/tag type indices and global reference types
before keeping interface entries. Exact function exports are unsupported.

`wasmparser` is not a production dependency. It remains a dev-dependency of the
parser crates for differential tests and benchmarks, and a patched fork in
`third-party/wasmparser` serves as a development oracle.

## Test coverage

- `scripts/test-wasm.py` and `scripts/test-wasm-gc.py` (both widths) run the
  differential and GC suites. Operand-stack and initializer type errors are
  caught by Node in these tests; invalid indices and unsupported encodings are
  linker diagnostics.
- `scripts/test-wasm-link-contract.py` validates final, partial, shared, PIE,
  stripped, build-ID and compressed output and shared-library interfaces with
  Node's validator.
- Data-staging tests in `test-wasm.py` compare buffered and staged output and
  check that fatal warnings preserve existing files and remove temporaries.
- Fuzz targets `wasm_input` (with valid and malformed shared-library export
  seeds), `wasm_dso` and the parser-crate targets run in the `formats-and-cli`
  shard of `.github/workflows/fuzz.yml`.
- `.github/workflows/ci.yml` runs `scripts/test-wasmparser-fork.py`, the
  fork's differential oracle against checksummed upstream.

The [validation-boundary audit](../../scripts/results/wasm-2026-09-18/validation-boundary/README.md)
records the comparison with LLD. Commands are in [TESTING.md](TESTING.md).
