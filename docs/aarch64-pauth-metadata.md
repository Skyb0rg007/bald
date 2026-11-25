# AArch64 PAuth ABI metadata

PAuth core information is two unsigned 64-bit words: platform and
signing-schema version, from `GNU_PROPERTY_AARCH64_FEATURE_PAUTH`
(`0xc0000001`, exactly 16 payload bytes) in either byte order. The first marked
object chooses the output identity; other marked objects must match both
words; unmarked objects do not erase it. An explicit invalid `(0,0)` is
distinct from no marking.

Under the LLD driver, `-z pauth-report=none|warning|error` (default `none`,
last wins) reports unmarked objects when some object is marked. Incompatible
marked identities always fail. Shared libraries keep their own identity but
their `PT_GNU_PROPERTY` notes are validated, including unused `--as-needed`
ones. GNU `--just-symbols` donors contribute notes; LLD treats donors as
unmarked.

`aeabi_pauthabi` attributes carry the same information in ULEB128 tags 1 and
2. Attribute `(0,0)` is unmarked and `(0,1)` maps to GNU invalid `(0,0)`;
`(0,N)` for `N>1` and malformed encodings are rejected. A note and attributes
on one object must agree after normalization. Unknown required vendors and
PAuth tags are rejected.

This follows the [Arm PAuth core-information definition](https://github.com/ARM-software/abi-aa/blob/main/pauthabielf64/pauthabielf64.rst#core-information)
and [build-attribute mapping](https://github.com/ARM-software/abi-aa/blob/main/buildattr64/buildattr64.rst#aeabi_pauthabi-and-gnu-program-properties).
Two deliberate differences from LLD 23.1.1: it truncates attribute values
above 32 bits (accepting incompatible identities), and it compares notes and
attributes before normalization (rejecting equivalent invalid encodings).

The LLD oracle test is
`cargo test --profile ci-test -p bald-gnu-property-metadata --test lld_pauth -- --ignored --nocapture`.
