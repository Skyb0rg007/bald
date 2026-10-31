# Default-script bounds and placement validation

The fixes cover F1842, F1843, F1845, F1846, F1847, F1871, F1907,
F1908, F1934, F1945, F1956, F1964, F1965, F1966, F1970 and F2004.

Regression coverage lives in `crates/bald/tests/elf_default_bounds_backlog.rs`
and `crates/bald-elf-reserved-symbols/tests/default_bounds.rs`. It includes
runtime COPY loading, exact explicit VMAs, GNU and LLD header/bound ownership,
RELRO and empty-data cursors, custom overwrite descriptions, positional tails,
empty orphan anchors, and AArch64/RISC-V assignment and dynamic-symbol policies.
Cross-target cases use LLVM MC; the x86 runtime cases require a Linux host.

The bounds microbenchmark used the existing `64-mixed-symtab` fixture against
57010aa91e (the main revision initially pulled). Ten interleaved runs per binary,
with alternating order and CPU affinity to CPU 0, each performed 1,000,000 global
preparations. Median elapsed times were 1.1668 s baseline and 1.0296 s candidate;
individual runs varied substantially while compilation ran elsewhere on the host.
This is a check for an obvious bounds-path regression, not a speedup claim or a
whole-link performance guarantee. The output fingerprints were identical.

Two tests in `elf_script_backlog` also fail on a clean build of 57010aa91e:
`declared_gnu_relro_uses_data_segment_bounds_instead_of_assigned_data` and
`implicit_startup_precedes_inputs_and_output_selects_the_artifact`. Their failure
signatures match the candidate: respectively a missing expected program header
and a startup process terminated by a signal. The other 19 tests passed.

After rebasing onto 5f888dc368, all 12 focused integration tests and all five
`elf_script_reductions` tests passed. The reserved-symbol policy and header tests
passed. The full script-backlog suite retained the same two baseline failures
and 19 passes. Crate-size, path-attribute and wildcard-import checks passed.
