# AArch64 ELF pointer authentication

Bald supports the AArch64 ELF PAuth ABI in both ELF byte orders. This includes
authenticated data pointers, signed GOT entries, authenticated TLS descriptors,
and runtime-selected IFUNC pointers. Signed and unsigned references to one
symbol retain separate GOT entries.

## Relocations and runtime contract

Authenticated data and GOT references emit the appropriate `AUTH_RELATIVE`,
`AUTH_ABS64`, `AUTH_GLOB_DAT`, or `AUTH_IRELATIVE` dynamic relocation. TLS
descriptors use `AUTH_TLSDESC`. All authenticated GOT-generating forms 581–594
and descriptor forms 595–598 are supported. Authenticated descriptors remain
descriptors in executables as required by the PAuth ABI; ordinary TLS access
keeps its existing relaxation rules.

The output retains the signing schema for the runtime: IA/IB/DA/DB key,
16-bit discriminator, address diversity, and reserved producer bits. The linker
emits the relocation contract; the platform runtime supplies the authentication
keys and signs the pointers at startup. Static executables retain authentication
relocations for their startup code to process. The regression fixture
[aarch64-pauth-runtime.S](../scripts/fixtures/aarch64-pauth-runtime.S) demonstrates
this contract under QEMU, including an actual relocated PIE load bias.

Unbound nonpreemptible weak references resolve to zero. Fixed absolute addresses
use a symbol-zero `AUTH_ABS64` record, so relocation does not add an image bias.
Local IFUNC authentication uses the original resolver address, including links
that also need a canonical unsigned function address. Authentication resolvers
follow the other runtime relocations.

## Compressed relocations

`--pack-dyn-relocs=relr` and `-z pack-relative-relocs` pack eligible signed
relative relocations into `.relr.auth.dyn`, with type `SHT_AARCH64_AUTH_RELR`
and the three `DT_AARCH64_AUTH_RELR*` tags. Ordinary RELR remains separate.
Even-addressed places can be encoded; bitmap steps are eight bytes.

The upper 32 bits of each packed place retain its schema. The final relative
addend must fit a signed 32-bit value; larger values and NOBITS places stay in
RELA. Address settlement recomputes this partition before emission. If script
feedback invalidates an established partition, that link falls back permanently
to RELA and removes the compressed table. Script patterns, aliases,
and start/end assignments see the generated table's settled size. With all
records packed, the output omits empty RELA dynamic tags.

Packed data edits occur after the parallel content and synthetic writers join
and before build-ID hashing. Their work visits the authenticated site indices.
Ordinary relocation records and GOT keys keep their existing compact sizes.

## ABI identity and diagnostics

[PAuth metadata](aarch64-pauth-metadata.md) describes the platform/schema
identity, modern build attributes, compatibility checks, and
`-z pauth-report=none|warning|error`. Incompatible identities and malformed
PAuth records are diagnosed. An authentication-bearing static image exposes
`_DYNAMIC` when it produces a dynamic table; ordinary static undefined-symbol
policies still apply.

The implementation follows the [Arm PAuth ELF ABI](https://github.com/ARM-software/abi-aa/blob/main/pauthabielf64/pauthabielf64.rst)
and [AArch64 build-attribute specification](https://github.com/ARM-software/abi-aa/blob/main/buildattr64/buildattr64.rst).
Pinned LLD 23.1.1 supplies differential controls for its supported forms. Tests
also cover ABI cases beyond that reference: relocation 598, authenticated
IFUNCs, simultaneous signed/unsigned TLS descriptors, fixed absolute and weak
null pointers, and full-width attribute identities. The reference's differing
behavior in those cases is recorded explicitly.

## Validation

The qualification record under `scripts/results/aarch64-pauth-2026-10-28`
contains executable hashes, source revisions, reference comparisons, QEMU
PAC/AUT execution, negative schema controls, retained/null/edit/fresh replays,
and paired instruction measurements. The runtime fixture uses an explicit ABI
startup rather than depending on the host system loader to support the new
relocations.
