# Audit 34 — BINFMT (binary-format readers and encoders)

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-BINFMT-01 | ELF32 widening copies every section separately, so aliased section headers multiply the arena image (n headers x m bytes) | unbounded-allocation | crates/bald-input-elf32/src/lib.rs:widen_in | crates/bald-input-elf32/tests/audit34_amplification.rs::aliased_sections_do_not_multiply_the_widened_image | failing |
| A34-BINFMT-02 | Incremental Mach-O LC_FUNCTION_STARTS ULEB reader shifts past 63 bits (debug panic, release wraps) and drops tenth-byte payload bits | crash | crates/bald-macho-incr-linkedit/src/linkedit.rs:decode_uleb | crates/bald-macho-incr-linkedit/src/linkedit.rs::tests::function_start_uleb_rejects_encodings_wider_than_u64 | fixed |
