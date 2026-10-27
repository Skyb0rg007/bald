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

#[test]
fn file_and_section_alignments_are_independent_powers_of_two() {
    let mut opts = ValidationOptions {
        machine: 0x8664,
        file_alignment: 0x200,
        section_alignment: 0x1000,
        stack_reserve: 0x100000,
        stack_commit: 0x1000,
        heap_reserve: 0x100000,
        heap_commit: 0x1000,
    };
    for (file, section) in [
        (0x2000, 0x1000),
        (0x200, 0x10),
        (0x10, 0x1000),
        (0x20000, 0x1000),
    ] {
        opts.file_alignment = file;
        opts.section_alignment = section;
        let (actual_file, actual_section, _, _) = validate_options(&[], &[], opts).unwrap();
        assert_eq!(
            (actual_file, actual_section),
            (u64::from(file), u64::from(section))
        );
    }
    for (file, section) in [(0, 0x1000), (0x200, 0), (0x300, 0x1000), (0x200, 0x30)] {
        opts.file_alignment = file;
        opts.section_alignment = section;
        assert!(validate_options(&[], &[], opts).is_err());
    }
}
