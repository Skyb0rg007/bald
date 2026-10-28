# AArch64 PAuth ABI metadata

PAuth core information is a pair of unsigned 64-bit values: platform and signing-schema version. Bald preserves both words of `GNU_PROPERTY_AARCH64_FEATURE_PAUTH` (`0xc0000001`, exactly 16 payload bytes), in either ELF byte order. The first marked selected object chooses the output identity. Another marked object must match both words; an unmarked object does not erase that identity. An explicit invalid identity `(0,0)` remains distinct from an absent marking.

Under the LLD driver, `-z pauth-report=none|warning|error` controls reports for unmarked objects when some selected object is marked. The default is `none`, the final setting wins, and an omitted or unknown value is an error. Incompatible marked identities always fail, independently of this setting. Reporting enabled on another architecture is rejected after target selection.

Modern `aeabi_pauthabi` attributes supply the same information through ULEB128 tags 1 and 2. Attribute `(0,0)` is unmarked; attribute `(0,1)` maps to GNU invalid `(0,0)`. Reserved `(0,N)` attribute pairs for `N>1` and overflowing/malformed PAuth encodings are rejected. A note and attributes on the same object must agree after normalization. Output core information is normalized into the GNU property note.

The implementation follows the [Arm PAuth ABI core-information definition](https://github.com/ARM-software/abi-aa/blob/main/pauthabielf64/pauthabielf64.rst#core-information) and [the build-attribute mapping](https://github.com/ARM-software/abi-aa/blob/main/buildattr64/buildattr64.rst#aeabi_pauthabi-and-gnu-program-properties). There are two deliberate corrections to pinned LLD 23.1.1: its attribute storage truncates values above 32 bits, potentially accepting incompatible signing identities, and its note/attribute comparison rejects equivalent invalid encodings before normalization. Bald preserves all 64 bits and compares the normalized identities. The executable reference oracle records these differences explicitly.

`GnuProperty` is a 24-byte output-layout record with inline storage for the second payload word. This applies to the small merged property list, not symbols or relocations. PAuth per-object vectors remain unallocated unless a PAuth note or attribute is present; ordinary links do not initialize tables or allocate PAuth state.

This metadata work is staged behind the linker integration guard until the authenticated relocation implementation is integrated. It does not by itself claim runtime relocation support.

Run focused tests with `cargo test --profile ci-test -p bald-gnu-property-metadata -p bald-gnu-properties -p bald-layout-records -p bald-args`. Run the actual ELF64LE/BE LLD oracle with `cargo test --profile ci-test -p bald-gnu-property-metadata --test lld_pauth -- --ignored --nocapture`; `BALD_REFERENCE_LLD` can select the pinned binary explicitly.
