# Audit 34 — linker script and pattern languages

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-SCRIPT-01 | GNU bracket expressions ignore collating symbols `[.c.]` and equivalence classes `[=c=]` | wrong-output | crates/bald-symbol-pattern/src/lib.rs:match_class | crates/bald-symbol-pattern/tests/audit34_posix_brackets.rs::collating_symbols_and_equivalence_classes_are_bracket_members | failing |
| A34-SCRIPT-02 | GNU bracket `[:name:]` with a non-lowercase or unknown name is treated as a literal `[` instead of glibc's rules | wrong-output | crates/bald-symbol-pattern/src/lib.rs:match_class | crates/bald-symbol-pattern/tests/audit34_posix_brackets.rs::class_names_follow_glibc_bracket_rules | failing |
| A34-SCRIPT-03 | `--defsym a-b=1` defines `a-b`; GNU and LLD lex defsym names in expression state where `-` ends the name | accepts-invalid | crates/bald-args-defsym-lex/src/lib.rs:parse | crates/bald-args-defsym-lex/tests/audit34_names.rs::hyphen_ends_a_gnu_defsym_name, ::hyphen_ends_an_lld_defsym_name | fixed (GNU) / failing (LLD) |
