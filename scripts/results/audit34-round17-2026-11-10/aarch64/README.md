> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# AArch64 GOT reach regression evidence

Commit `bb60f0066a` added a file-filtering shortcut for short AArch64 images:
when every large input symbol is local, it walked only files containing a
large input symbol. A far script-defined global does not appear in any input
symbol's `st_value`, so a GOT reference from another file was skipped. GNU
personality then refused the otherwise valid link with a GOT-page range error.

`forward-before.json` records real GNU ld and exact `4864b8ef41` linking and
running the same objects successfully, while exact `bb60f0066a` refuses them.
`forward-before.log` is the corresponding new regression-test failure.

The inverse matters too: a low target can be out of reach from a high, narrow
image. `inverse-before-after.json` covers both a script-defined low target and
a native low SHN_ABS target with text at 8 GiB. GNU ld, `4864b8ef41`, and the
repaired candidate all link and run successfully; `bb60f0066a` refuses both.
`inverse-repro.py` reproduces that comparison when given the frozen binaries.
The earlier `inverse-before.json` retains the first GNU-qualified probe.

The repair checks only existing script assignment names for wide resolved
values. It also uses the existing allocated-address bounds check for high
AArch64 images. Ordinary low images with only unrelated large local constants
retain the file-filtering shortcut. No additional whole-symbol pass is added,
and `--no-relax` avoids the new script lookups.

The integration test covers six definition forms, each with and without the
unrelated local constant: numeric `--defsym`, implicit absolute and arithmetic
assignments, a section-relative INSERT assignment, and high-site/low-target
script and native definitions. GNU reference and both bald personalities link
and execute all 12 settings, for 36 checked outputs. `fixed-fixtures.log`
records the standalone test against the fresh repaired candidate.

`reference-matrix.py` independently runs all 12 settings through real GNU ld
and genuine pinned LLD 23.1.1. All 24 reference outputs execute successfully;
commands, tool versions, and outputs are in `reference-matrix.json`. There
are no missing-tool skips.

The initial high-address full script placed RX text and RW GOT LOADs in the
same page. Genuine LLD 23.1.1 and every bald baseline then faulted at the entry
point because the RW mapping removed execute permission. That fixture is not
repair evidence. The valid fixture aligns the GOT to 64 KiB, preserving the
high, narrow image. Its excluded predecessor is recorded explicitly in
`unaligned-lld-fixture-exclusion.json`.
