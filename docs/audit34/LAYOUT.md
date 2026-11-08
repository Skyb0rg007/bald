# Audit 34 — static ELF output layout and section-level transformations

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-LAYOUT-01 | A layout pushed past 2^64 (`ld.lld -Ttext=0xfffffffffffff000`, `--section-start=.foo=...`, `--image-base=... -z noseparate-code`; GNU mode with `-z noseparate-code`) panics "attempt to add with overflow" placing the next LOAD; LLD reports "address ... is smaller than image base" | crash | crates/bald-layout-user-placement/src/lib.rs:next_segment_start | crates/bald/tests/audit34_layout.rs::a_layout_wrapping_past_the_address_space_is_an_error_not_a_panic | failing |
| A34-LAYOUT-02 | `ld.lld --section-start=.tdata=0xfffffffffffff000` panics "attempt to subtract with overflow" (RELRO end page-rounded to 0, then `memsz = vaddr - seg_vaddr`) | crash | crates/bald-layout-builtin-segments/src/lib.rs (segment loop, `seg.memsz`) | crates/bald/tests/audit34_layout.rs::a_tls_section_at_the_top_of_the_address_space_is_an_error_not_a_panic | failing |
| A34-LAYOUT-03 | GNU `-n -Ttext=0xffffffffffffe000` with `.data.rel.ro` panics "attempt to subtract with overflow" placing the RELRO start (`align_up(end, page)` wraps, then `desired - size`) | crash | crates/bald-layout-builtin-segments/src/lib.rs (RELRO start fold) | crates/bald/tests/audit34_layout.rs::an_nmagic_relro_run_past_the_address_space_is_an_error_not_a_panic | failing |
| A34-LAYOUT-04 | GNU mode `--compress-debug-sections`: compressed sections get `sh_addralign` 1 at unaligned offsets (GNU ld: Chdr alignment 8/4, aligned offset; lld uses 1) | wrong-output (low) | crates/bald-output-build/src/lib.rs:compress_sections/apply_compressed_sections | crates/bald/tests/audit34_layout.rs::gnu_compressed_debug_sections_align_their_compression_header | failing |

A34-LAYOUT-01..03 are one family (unchecked address arithmetic near the top
of the address space in segment planning) but three separate crash sites.
