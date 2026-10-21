use bald_pe_write_plan::{ValidationOptions, validate_options};

/// lld-link and GNU ld write a commit above its reserve as given.
#[test]
fn commit_above_reserve_is_accepted() {
    let opts = ValidationOptions {
        machine: 0x8664,
        file_alignment: 0x200,
        section_alignment: 0x1000,
        stack_reserve: 0x800,
        stack_commit: 0x2000,
        heap_reserve: 0x800,
        heap_commit: 0x3000,
    };
    validate_options(&[], &[], opts).unwrap();
}
