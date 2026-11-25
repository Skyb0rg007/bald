# AArch64 ELF pointer authentication

Bald supports the AArch64 ELF PAuth ABI in both byte orders: authenticated
data pointers, signed GOT entries, authenticated TLS descriptors and IFUNC
pointers. Signed and unsigned references to one symbol keep separate GOT and
descriptor slots.

## Relocations and runtime contract

Authenticated references emit `AUTH_RELATIVE`, `AUTH_ABS64`,
`AUTH_GLOB_DAT`, `AUTH_IRELATIVE` or `AUTH_TLSDESC`. All GOT-generating forms
581–594 and descriptor forms 595–598 are supported. Authenticated descriptors
stay descriptors in executables, as the ABI requires.

The output keeps the signing schema (key, 16-bit discriminator, address
diversity, reserved bits); the platform runtime signs the pointers at startup.
Static executables keep authentication relocations for their startup code.
[aarch64-pauth-loader.S](../scripts/fixtures/aarch64-pauth-loader.S)
demonstrates this under QEMU.

- Nonpreemptible undefined weak data references resolve to the unsigned
  addend with no authentication record (addend zero stays NULL), following
  [LLVM PR194636](https://github.com/llvm/llvm-project/pull/194636) and
  [Arm PR391](https://github.com/ARM-software/abi-aa/pull/391). Preemptible
  ones keep symbolic records; weak GOT slots stay zero. A literal symbol-zero
  relocation keeps `AUTH_ABS64`.
- Fixed absolute addresses use a symbol-zero `AUTH_ABS64`, so no image bias
  is added.
- If unsigned references give an IFUNC a canonical IPLT address, signed
  references authenticate that pointer, preserving identity; otherwise
  `AUTH_IRELATIVE` uses the resolver.

## Compressed relocations

`--pack-dyn-relocs=relr` and `-z pack-relative-relocs` pack eligible signed
relative relocations into `.relr.auth.dyn` (`SHT_AARCH64_AUTH_RELR`,
`DT_AARCH64_AUTH_RELR*`). The upper 32 bits of each place keep its schema, so
the final addend must fit a signed 32-bit value; larger addends and NOBITS
places stay in RELA. If script feedback invalidates the partition, the link
falls back to RELA.

## Identity and diagnostics

[PAuth metadata](aarch64-pauth-metadata.md) covers the platform/schema
identity, build attributes and `-z pauth-report=`.

Pinned LLD 23.1.1 differs (and is not used as the oracle) for: relocation
598, authenticated IFUNCs, mixed signed/unsigned slots (it rejects them),
fixed absolute targets (it uses a base-relative record), unsigned weak
addends (it predates the correction), and full-width attribute identities.
`scripts/test-correctness-f649-relocs.py` and
`scripts/test-correctness-f649-metadata.py` record those differences.
