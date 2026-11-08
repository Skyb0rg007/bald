# Audit 34 — ARGS ledger

Command-line, response-file, text-format inputs and serialized state outside
linker scripts. References: GNU ld 2.42 (x86_64 and aarch64 builds), LLD 23.

| ID | Title | Severity | Where | Test | Status |
|----|-------|----------|-------|------|--------|
| A34-ARGS-01 | `--sort_common` / `-sort_common` (lexsup.c alias) rejected as unknown | wrong-output (valid command rejected) | bald-args-parse-a/src/elf.rs `handle` | crates/bald-args/tests/audit34_args.rs::a34_args_01_sort_common_underscore_alias | fixed |
| A34-ARGS-02 | `--noinhibit_exec` (lexsup.c alias) rejected as unknown | wrong-output (valid command rejected) | bald-args-parse-a/src/elf.rs `handle` | crates/bald-args/tests/audit34_args.rs::a34_args_02_noinhibit_exec_underscore_alias | fixed |
| A34-ARGS-03 | `--dll-verbose` (lexsup.c alias of `--verbose`) rejected as unknown | wrong-output (valid command rejected) | bald-args-parse-b/src/core.rs `handle` | crates/bald-args/tests/audit34_args.rs::a34_args_03_dll_verbose_alias | fixed |
| A34-ARGS-04 | Separate value of `-flto-partition`/`--flto-partition`/`--fuse-ld` not consumed (read as an input, or "unknown flag") | wrong-output | bald-args-parse-b/src/compat.rs `handle` | crates/bald-args/tests/audit34_args.rs::a34_args_04_ignored_options_consume_their_separate_value | fixed |
| A34-ARGS-05 | `--noinhibit`/`-noinh` accepted; GNU's getopt_long_only calls any second partial match ambiguous | wrong-output (ambiguous abbreviation accepted) | bald-args-spelling/src/lib.rs `gnu_abbreviation_iter` | crates/bald-args/tests/audit34_args.rs::a34_args_05_long_only_abbreviations_of_aliases_are_ambiguous | fixed |
| A34-ARGS-06 | riscv-only `--no-relax-gp` makes `--no-rel`/`--no-rela` ambiguous for x86_64/aarch64 (even with explicit `-m elf_x86_64`) | wrong-output (valid abbreviation rejected) | bald-args-spelling gnu-options.txt union / `gnu_abbreviation_iter` | crates/bald-args/tests/audit34_args.rs::a34_args_06_riscv_only_option_does_not_make_x86_abbreviation_ambiguous | failing |
| A34-ARGS-07 | `--force-exe-suffix` rejected on ELF links as "a PE/COFF option" though it is a generic GNU option | wrong-output (valid command rejected) | bald-args-parse-b/src/pe.rs `handle` | crates/bald-args/tests/audit34_args.rs::a34_args_07_force_exe_suffix_is_not_pe_only | fixed |
