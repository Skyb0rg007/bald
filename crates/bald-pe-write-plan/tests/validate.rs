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

#[test]
fn pe32_size_widths_are_checked_as_options_before_header_emission() {
    let maximum = u64::from(u32::MAX);
    let valid = ValidationOptions {
        machine: 0x14c,
        file_alignment: 0x200,
        section_alignment: 0x1000,
        stack_reserve: maximum,
        stack_commit: maximum,
        heap_reserve: maximum,
        heap_commit: maximum,
    };
    validate_options(&[], &[], valid).unwrap();
    for field in 0..4 {
        let mut invalid = valid;
        let (name, value) = match field {
            0 => ("/STACK reserve", &mut invalid.stack_reserve),
            1 => ("/STACK commit", &mut invalid.stack_commit),
            2 => ("/HEAP reserve", &mut invalid.heap_reserve),
            _ => ("/HEAP commit", &mut invalid.heap_commit),
        };
        *value += 1;
        let error = validate_options(&[], &[], invalid).unwrap_err().to_string();
        assert!(error.contains(name) && error.contains("32-bit"), "{error}");
    }
}
