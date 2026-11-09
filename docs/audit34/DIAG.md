# Audit 34 — DIAG (accept/reject/warn decisions)

Differential against GNU ld 2.42 (x86-64 and aarch64 Ubuntu builds; `-w`
also checked with GNU ld 2.44) and LLD 23.1.1, comparing exit status,
whether an output file is written, and whether a warning/error of the kind
is emitted (not wording).

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-DIAG-01 | GNU mode `-w`/`--no-warnings` still fails the link on non-fatal errors (undefined reference, duplicate definition); GNU ld 2.42/2.44 suppress them, exit 0 and write the output | rejection | `-w` only filters warnings; resolve-time undefined/duplicate errors ignore it (`bald-args-diagnostics`, `bald-elf-diagnostics`) | `crates/bald/tests/audit34_diag.rs::gnu_no_warnings_writes_the_output_through_an_undefined_reference`, `::gnu_no_warnings_writes_the_output_through_a_duplicate_definition` | failing |
| A34-DIAG-02 | ld.lld mode acts on `--warn-execstack` and `--warn-shared-textrel`, which LLD 23 accepts and ignores, so `--fatal-warnings` fails the link | rejection | `crates/bald-args-parse-a/src/elf.rs` `handle` | `crates/bald-args/tests/audit34_diag.rs::lld_ignores_gnu_warn_execstack_and_warn_shared_textrel`; e2e `crates/bald/tests/audit34_diag.rs::lld_ignores_warn_execstack`, `::lld_ignores_warn_shared_textrel` | fixed (unit test passes; e2e passes once the binary is rebuilt) |
| A34-DIAG-03 | GNU mode lacks GNU's "alignment N of normal symbol `x' ... is smaller than M used by the common definition" warning (definition overriding a more-aligned COMMON) | acceptance under `--fatal-warnings` | no such check; `crates/bald-elf-common-policy/src/warnings.rs` has only `--warn-common` | `crates/bald/tests/audit34_diag.rs::gnu_warns_when_a_definition_is_less_aligned_than_the_common_it_overrides` | failing |
| A34-DIAG-04 | GNU mode lacks GNU's "size of symbol `x' changed from 16 in c2.o to 8 in d8.o" warning (sized definition, object or DSO, replacing a COMMON of another size) | acceptance under `--fatal-warnings` | no such check (`bald-elf-common-policy`) | `crates/bald/tests/audit34_diag.rs::gnu_warns_when_a_definition_changes_the_size_of_a_common` | failing |
| A34-DIAG-05 | GNU mode makes a parse-time warning ("-z bogus ignored") fatal under a *later* `--fatal-warnings`; GNU ld 2.42 decides at emission time and links | rejection (low) | `--fatal-warnings` applied to the final warning count (`bald-args-diagnostics`) | `crates/bald/tests/audit34_diag.rs::gnu_parse_time_warning_before_fatal_warnings_is_not_fatal` | failing |
| A34-DIAG-06 | ld.lld mode lacks LLD's "duplicate ordered symbol" warning for a name listed twice in `--symbol-ordering-file` | acceptance under `--fatal-warnings` | `crates/bald-layout-bin-ordering/src/lib.rs` `symbol_order_sections` | `crates/bald/tests/audit34_diag.rs::lld_warns_about_a_duplicate_ordered_symbol` | failing |
