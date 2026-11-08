# Audit 34 — linker script and pattern languages

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-SCRIPT-01 | GNU bracket expressions ignore collating symbols `[.c.]` and equivalence classes `[=c=]` | wrong-output | crates/bald-symbol-pattern/src/lib.rs:match_class | crates/bald-symbol-pattern/tests/audit34_posix_brackets.rs::collating_symbols_and_equivalence_classes_are_bracket_members | failing |
| A34-SCRIPT-02 | GNU bracket `[:name:]` with a non-lowercase or unknown name is treated as a literal `[` instead of glibc's rules | wrong-output | crates/bald-symbol-pattern/src/lib.rs:match_class | crates/bald-symbol-pattern/tests/audit34_posix_brackets.rs::class_names_follow_glibc_bracket_rules | failing |
| A34-SCRIPT-03 | `--defsym a-b=1` defines `a-b`; GNU and LLD lex defsym names in expression state where `-` ends the name | accepts-invalid | crates/bald-args-defsym-lex/src/lib.rs:parse | crates/bald-args-defsym-lex/tests/audit34_names.rs::hyphen_ends_a_gnu_defsym_name, ::hyphen_ends_an_lld_defsym_name | fixed (GNU) / failing (LLD) |
| A34-SCRIPT-04 | `--defsym .=X` without `-T` emits a GLOBAL ABS symbol named `.` (GNU and LLD emit none) | wrong-output | default-layout --defsym symbol creation (bald-args-defsym-order) | crates/bald/tests/audit34_script.rs::defsym_dot_without_a_script_defines_no_symbol | failing |
| A34-SCRIPT-05 | Implicit linker script assignments run after a later `--defsym`, so `DEFINED()` sees it (GNU splices the script at its input position) | wrong-output | bald-args-defsym-order (implicit script ordering) | crates/bald/tests/audit34_script.rs::implicit_script_precedes_a_later_defsym_for_defined | failing |
| A34-SCRIPT-06 | LLD mode: `--defsym a=DEFINED(a)+1` gives 1; LLD gives defsyms script order 0 so DEFINED sees its own name (2) | wrong-output | LLD --defsym evaluation | crates/bald/tests/audit34_script.rs::lld_defsym_sees_its_own_name_as_defined | failing |
