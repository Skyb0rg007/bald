# Audit 34: PE

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-PE-01 | lld-link output order puts `.pdata` before `.data` and an unmerged `.bss` last (LLD: `.text .bss .rdata .buildid .data .pdata ...`) | wrong-output | crates/bald-pe-write-prepare/src/synthetics.rs:output_order_with_text | crates/bald/tests/audit34_pe.rs::lld_link_standard_output_sections_follow_lld_creation_order | failing |
| A34-PE-02 | lld-link non-standard output sections (and MinGW `.debug_*`) keep first-seen order instead of LLD's name order | wrong-output | crates/bald-pe-write-prepare/src/synthetics.rs:output_order_with_text | crates/bald/tests/audit34_pe.rs::lld_link_custom_output_sections_are_sorted_by_name | failing |
| A34-PE-03 | lld-link leaves custom discardable sections among mapped ones (LLD moves every DISCARDABLE section last) | wrong-output | crates/bald-pe-write-prepare/src/synthetics.rs:output_order_with_text | crates/bald/tests/audit34_pe.rs::lld_link_discardable_custom_sections_go_last | failing |
| A34-PE-04 | ld.lld MinGW / `-lldmingw` sorts COMDAT `.text$x`/`.data$x`/`.rdata$x`/`.pdata$x`/`.xdata$x`/`.eh_frame$x` by name; LLD strips the group suffix and keeps input order | wrong-output | crates/bald-pe-section-discovery/src/lib.rs:discover | crates/bald-pe-section-discovery/tests/mingw_comdat_order.rs::mingw_comdat_dollar_sections_keep_input_order | fixed |
