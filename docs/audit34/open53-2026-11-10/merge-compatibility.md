# Qualified merge compatibility checks

All **69 comparisons pass** on source commit
`5995fb96fa85100d6d76c594a82c5529d9885154`, using the immutable debug binary
with SHA-256 `4fabb69ae02f95ff28b78c353601f698a09ac2b0832b190e3abf4ffe93568ee4`.
These are compatibility checks; the 53-finding scope and performance criteria
remain unchanged.

- **8 sysroot cases:** actual archive functions return 11 or 22, matching GNU
  ld 2.44 and LLD 23 in their respective personalities. GNU concatenates a
  relative `=dir` suffix; LLD joins it as a path. Separator controls pass.
- **25 TLS layouts:** PT_TLS alignment and `.tdata` section alignment match
  LLD 23 across normal, separate-code, noseparate-code, `-n`, and `-N` layouts.
  The compact layouts retain LLD's intentional unaligned cases.
- **36 script layouts:** section addresses, offsets, sizes, alignments and
  flags match LLD 23. Padding follows the last executable LOAD, preserving both
  the older final-code padding check and intermediate read-only/code segments.

The [qualified receipt](qualified-merge-compatibility.json) records the binary
guards and replay-script hashes. All raw receipts are preserved in its small
verified archive. Earlier intermediate and negative-check receipts remain
unchanged as history. These checks make no performance-acceptance claim.
