# F1608–F1611 validation

The production release binary passes
`python3 scripts/test-correctness-f1608-f1611.py target/release/bald`.
The cases cover both sides of all four absent LLD synthetic anchors,
unique GNU data copies with both explicit-address spellings, low and high
large-data cursors, populated large data, and GNU/LLD RISC-V binding rules.
Explicit RISC-V relocation directives keep assembler expansion from replacing
the branch relocations under test with JAL.

Targeted tests pass for bald-output-section-bits, bald-layout-insert-contract,
bald-layout-script-types, bald-layout-assign-symbols, bald-reloc-scan-riscv64,
bald-layout-builtin-segments, and bald-layout-script-order. Crate-size,
path-attribute, wildcard-import, formatting, and whitespace checks pass.

Performance controls compare the production release profile (ThinLTO,
one codegen unit) at upstream aacfe0ce2f with the same source plus these
four fixes (fc6f9c153b). Each control uses one worker, disables Bald caching,
and takes the median of three Callgrind instruction counts. Control outputs
must match byte for byte. These controls measure ordinary GNU layout,
unique sections without explicit addresses, and 4,096 RISC-V branches.

Run `python3 scripts/bench-correctness-f1608-f1611.py BASELINE CANDIDATE`
with Valgrind on PATH (or set VALGRIND to its executable).

| Control | Baseline instructions | Candidate instructions | Change |
| --- | ---: | ---: | ---: |
| ordinary | 1,694,594 | 1,695,007 | +0.024% |
| unique | 1,697,881 | 1,698,309 | +0.025% |
| riscv-branches | 3,259,177 | 3,259,591 | +0.013% |

All controls remain within 0.026%; outputs match byte for byte.
