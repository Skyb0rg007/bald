# Wasm linker validation boundary

Audit date: 2026-09-18. This records the intended division of responsibility and
migration requirements; the runtime still performs full validation today.

The normal linker must safely consume its input, implement the linking ABI,
and preserve validity when transforming valid supported objects. It need not
prove that every copied function is a valid WebAssembly program. Full program
validation belongs in an explicit verification mode and in development checks.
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

The following current passes should move behind explicit verification, once
remaining dependencies are removed:

- Full final-output validation in `bald-wasm/src/lib.rs`.
- Overlapped body validation in `bald-wasm-finish`, and validation inside staged
  publication in `bald-wasm-output`. Changing only the facade would leave these
  costs active on other output paths.
- Whole shared-library `Validator::validate_all` in `bald-wasm-dso`. Replace its
  interface checks before removing the body work.
- Reparsing our own relocatable output solely as a self-check. Keep input
  metadata checks on every invocation; put output round trips in verification
  and partial-link interoperability tests.

This does not imply that the `validate` Cargo feature or our parser dependency
can disappear immediately. Recursive-type validation and the optional verifier
still use it. A parser replacement should not implement a new general function
validator merely to retain today's default pass.

## Dependencies found in the audit

1. **Shared-library export indices currently rely on the full validator.**
   `bald-wasm-dso/src/dso.rs` directly indexes `functions`, `globals` and `tags`
   using export indices. Removing the earlier validator alone introduces panic
   paths. Use checked lookups and explicit diagnostics. Also preserve duplicate
   export detection and function/tag/reference-type validity for the interfaces
   we consume; the export map would otherwise overwrite duplicates silently.
2. **Modern type validation is separate from output body validation.**
   `InputTypes::read` validates a module containing only the type section. Keep
   this while linking recursive groups and comparing cross-object types. The
   independent GC/type tests cover invalid references and non-function types.
3. **Several tests intentionally require extra validation.**
   The name/validation pipeline, stripped-output pipeline and plain-name
   collection tests in `scripts/test-wasm.py` corrupt an instruction to create
   stack underflow and require a final validation error. Move that expectation
   to explicit verification tests; retain their publication, thread-count and
   output-equivalence coverage. Update phase-trace expectations too.
4. **Current fuzz entry points are predominantly parser checks.**
   `bald_wasm::fuzz_input` exercises object/archive/shared-library readers. Keep
   those crash checks and separately validate successful links of valid generated
   inputs. Do not require successful links of arbitrary invalid instruction
   bytes to pass a runtime validator after changing the default contract.
5. **Full validation is an independent implementation oracle.**
   Keep upstream wasmparser in CI/fuzzing/verification rather than replacing it
   with the same new implementation being tested. Existing application runtime,
   differential, GC and direct/partial/compressed-link tests remain necessary.

## Evidence and migration gate

The [69-case audit](../../scripts/results/wasm-2026-09-18/validation-boundary/README.md)
compares Bald's input parser, the production linker and LLD 22. All six ordinary
malformed-function cases are accepted by our input parser and LLD, then rejected
by Bald's final validator. Node rejects all six corresponding wasm32 LLD outputs.
The same linker outcome holds for wasm64, without a runtime-validation claim.
The cases cover underflow, wrong result type, bad local index, bad branch depth,
unknown opcode and missing function end. These are outside the metadata and
relocation checks needed for the ordinary copying path.

Before changing defaults, implement the shared-interface guards above, route
full verification consistently across ordinary/staged/partial/shared output,
and exercise mandatory diagnostics with verification disabled. Preserve the
current full-check behavior in verification mode. Run malformed-input/fuzz,
recursive-type, signature/feature, direct/partial/compressed, DSO and application
runtime suites. Benchmark the resulting normal path directly; sampled validation
CPU percentages do not predict an equal wall-time saving.

The audit establishes the boundary and concrete dependencies, not a proof that
no other implicit validator assumptions exist. The migration's unchecked-index
review and verifier-disabled regression runs are required before switching the
default. No need to rewrite a complete validator to make that transition.
