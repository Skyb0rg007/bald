# AArch64 pointer authentication

Bald preserves and checks the PAuth ABI core information carried by GNU
properties and required `aeabi_pauthabi` build attributes. It emits authenticated
pointer, GOT, and TLS descriptor relocations for AArch64 in both data byte orders.

`R_AARCH64_AUTH_ABS64` preserves the input signing schema: instruction/data keys
A/B, the 16-bit discriminator, address diversity, and reserved schema bits. Local
addresses use `AUTH_RELATIVE`; imported or interposable addresses use symbolic
`AUTH_ABS64` or `AUTH_GLOB_DAT`. Nonpreemptible IFUNCs use `AUTH_IRELATIVE`, with
resolver records ordered after the records their resolvers can read. Fixed
absolute addresses use `AUTH_ABS64` with symbol index zero, so loading a PIE at a
different address does not move the absolute target.

All published authenticated GOT instruction forms, including MOVW/GOTOFF forms,
are supported. Signed TLS descriptors keep their authenticated resolver sequence;
the linker also accepts the newer `AUTH_TLSDESC_CALL` relocation. A symbol can be
accessed through both signed and unsigned GOT or TLS descriptor references:
Bald allocates separate slots with the required schemas. When ordinary IFUNC
references already establish a canonical IPLT pointer, its signed counterpart
uses the same pointer, preserving identity after authentication.

`--pack-dyn-relocs=relr` and `-z pack-relative-relocs` compress representable signed
relative records in `.relr.auth.dyn`, with the `SHT_AARCH64_AUTH_RELR` section type
and matching `DT_AARCH64_AUTH_RELR`, `AUTH_RELRSZ`, and `AUTH_RELRENT` entries.
Unaligned places and addends outside the signed 32-bit implicit-addend range keep
their RELA records. Address assignment checks the range again after compression
changes section sizes; overflow falls back to RELA without oscillating.

A statically unresolved weak authenticated pointer contains its unsigned addend
(and its GOT slot contains zero), without a signing record. A weak reference
that the loader may resolve keeps a symbolic record. This follows the merged
[LLVM weak-pointer correction](https://github.com/llvm/llvm-project/pull/194636)
and the corresponding [Arm ABI clarification](https://github.com/ARM-software/abi-aa/pull/391),
which is still under review. Bald follows the merged LLVM behavior for nonzero
addends; the older published wording did not distinguish that case.

Programs need an ABI-compatible startup routine or dynamic loader to consume
signing records before using their pointers. The regression startup carrier
consumes both RELA and AUTH_RELR records and executes actual PAC authentication,
indirect calls, IFUNC resolution, and signed TLS descriptor accesses under
`qemu-aarch64-static -cpu max`.

The independent tests are in `scripts/test-correctness-f649-relocs.py` and
`scripts/test-correctness-f649-metadata.py`. LLVM 23.1.1 provides an oracle for its
implemented forms. Its packed big-endian addend encoding, absolute-target base
relocations, and unresolved weak signing predate the corrections covered by
Bald's ABI and execution regressions; those cases use independent checks. LLD23
also refuses mixed signed/unsigned slots, which Bald exercises with separate
slots and runtime pointer comparisons.

The format and relocation definitions are in the
[Arm PAuth ELF ABI](https://github.com/ARM-software/abi-aa/blob/main/pauthabielf64/pauthabielf64.rst)
and [AAELF64](https://github.com/ARM-software/abi-aa/blob/main/aaelf64/aaelf64.rst).
Symbol index zero has value zero according to
[the generic ELF relocation rules](https://gabi.xinuos.com/elf/06-reloc.html).
