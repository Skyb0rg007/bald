# Wasm linker validation boundary

Implemented 2026-09-18. Linking performs the mandatory checks below.

The normal linker must safely consume its input, implement the linking ABI,
and preserve validity when transforming valid supported objects. It need not
prove that every copied function is a valid WebAssembly program. Full program
validation belongs in external validators, runtimes and development checks.
Accepting malformed bytecode is not a promise that it will execute successfully.

The [object linking conventions](https://github.com/WebAssembly/tool-conventions/blob/main/Linking.md#overview)
explicitly design linking to avoid disassembling code. They specify relocation
and feature-compatibility requirements and condition output guarantees on valid
input objects. [LLD's documentation](https://lld.llvm.org/WebAssembly.html#function-signatures)
describes link-time signature checks and typed trap stubs. The
[LLVM object reader](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Object/WasmObjectFile.cpp#L1584)
frames function bodies without type-checking their instruction streams.
These establish a useful boundary, not a requirement to reproduce every LLD
acceptance decision or failure on malformed inputs.

## Checks that belong in normal linking

| Responsibility | Current implementation / reason |
| --- | --- |
| Safe reads, bounded lengths/counts, integer overflow, string decoding | `bald-wasm-binary`, `bald-wasm-parse`, archive readers. Every byte range and index actually consumed must be checked independently of later validation. |
| Object/linking metadata and supported format | `bald-wasm-parse`: module header, linking version, symbols, section/body framing, function/code counts, data metadata, constructors and COMDATs. Reject semantics we cannot implement. |
| Relocation target, symbol kind, index, width, padding and chunk bounds | `bald-wasm-input-relocs`; `bald-wasm-patch` also checks computed values and overflow. A type-correct Wasm module does not prove its linking metadata is correct. |
| Symbol resolution and cross-object compatibility | `bald-wasm-select`, `bald-wasm-imports`, `bald-wasm-gc`, `bald-wasm-tables`: function signatures, globals, tags, tables, weak/strong selection, duplicates, imports/exports and typed trap recovery. Honor existing compatibility flags. |
| ABI and feature compatibility | `bald-wasm-features`, memory/table layout: memory32/64, table widths, shared memory/TLS, allowed/required/disallowed features and layout limits. |
| Type identity and remapping | `bald-wasm-types`: recursive groups, type kinds, references, canonical identity, subtype relationships relevant to linking. Keep the focused type-section validator until those invariants are independently checked. |
| Expressions and instruction operands that Bald transforms | Initializers, GC/typed-reference type relocations, passive data/element indices, relocation compression. Decode/check what the transform requires; preserve unrelated instruction bytes. |
| Correct generated output | Layout, index maps, imports/exports, synthetic functions and relocation application are our responsibility. Check locally during construction and verify outputs independently in tests. |
| Atomic publication and diagnostics | Failed links preserve existing output, including fatal warnings. This must not depend on enabling full validation. |

Bald supports recursive GC types and passive-segment transformations beyond the
pinned LLD 22 object's capabilities. Its selective operator scan in
`bald-wasm-code-relocs` is real linking work: it discovers references whose
indices or liveness change. Removing all instruction decoding would break that
support. It does not follow that every function needs operand-stack validation.

Some malformed-input policies are stricter than observed LLD behavior, including
rejecting overlapping relocations. They are existing defensive/compatibility
policies, not all universal linker requirements. Evaluate them individually;
copying LLD's tolerance or crashes is not the goal. In particular, relocation
value overflow must remain a link error even where a reference version truncates.

## Checks outside the normal linker's remit

A whole-function proof of operand-stack types, block result types, branch-depth
validity, local initialization, local-index validity, or every instruction's
semantic constraints is not needed for byte ranges the linker simply copies.
Likewise, validating the bodies of an already-linked shared library is unnecessary
when only its interface is consumed. Unknown/malformed instructions still need
rejection if an enabled transformation must decode them; do not conflate that
with type-checking every function on every link.

Full final-output validation, overlapped body validation, staged-output
validation, whole shared-library validation and reparsing our own relocatable
output solely as a self-check have been removed. The two first-party function
validation crates and their output-publication plumbing have been deleted.

The `validate` Cargo feature remains necessary for focused recursive-type
validation in `InputTypes::read`. A parser replacement need not implement
a general function validator.

## Independent checks and development coverage

The shared-library reader now checks export indices in every namespace, duplicate
export names, section order/uniqueness, function/code counts, function/tag type
indices and global reference types before retaining interface entries. The full
validator is no longer a prerequisite for safe table indexing. Unknown exact
function exports remain unsupported.

`InputTypes::read` still validates recursive type sections. GC relocation and
passive-segment scans remain on the default path. These are linking operations,
not generic function verification. Operand-stack and initializer expression type
errors are checked by Node in tests; invalid indices and unsupported encodings
remain linker diagnostics.

CI runs the ordinary differential suite and the main binary suite, plus GC tests
for both memory widths. The dedicated link-contract suite exercises
ordinary/partial/shared/PIE/stripped/build-ID/compressed output and shared-library
interfaces against Node's validator. Data-staging tests compare buffered and
staged output and ensure fatal warnings preserve existing files and remove
temporary files.

`wasm_input` fuzzing runs in the formats/CLI CI shard, with valid and malformed
shared-library export seeds. The fork's differential oracle against checksummed
upstream and application runtime checks remain independent correctness checks.
No replacement general-purpose function validator was introduced.

## Evidence

The [69-case audit](../../scripts/results/wasm-2026-09-18/validation-boundary/README.md)
compares Bald's input parser, the production linker and LLD 22. In the pre-change audit, all six ordinary
malformed-function cases were accepted by our input parser and LLD, then rejected
by Bald's formerly mandatory final validator. Node rejects all six corresponding wasm32 LLD outputs.
The same linker outcome holds for wasm64, without a runtime-validation claim.
The cases cover underflow, wrong result type, bad local index, bad branch depth,
unknown opcode and missing function end. These are outside the metadata and
relocation checks needed for the ordinary copying path.

Implementation checks (2026-09-18): 25 Rust contract tests, five link-contract
tests, 46 GC tests per memory width, 2,694 malformed-input cases, and Emscripten
partial/shared-library runtime tests passed. The 186-test integration run had nine
skips and one transient executable-not-found error during a concurrent rebuild;
that WASI test passed when rerun after the build. A 31-second fuzz smoke test
completed 216,916 executions without a failure. Strict Clippy, the Windows cross
check, the fuzz workspace check, and the 342-crate size check passed.
