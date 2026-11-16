use bald_address_domains::{FileOffset, Lma};
use bald_layout_merge_types::OutputSection;
use bald_layout_script_output::pass::load_address;
use bald_output_section_bits::{BackendMetadata, HostedInputs, ScriptInputPolicy};
use bald_script_symbol_types::snapshots::Overlay;

#[test]
fn lld_inherits_the_exact_delta_while_gnu_aligns_and_resets_backwards() {
    let mut section = OutputSection {
        mbind_node: 0,
        name: b".data2".as_slice().into(),
        flags: 3,
        sh_type: 1,
        script_command: None,
        align: 8,
        size: 8,
        entsize: 0,
        addr: 0x8008,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: BackendMetadata::NONE,
        script_input_policy: ScriptInputPolicy::NONE,
    };
    // A preceding AT> region resets LLD's offset for every permission class.
    for flags in [2, 3, 6, 7] {
        section.flags = flags;
        assert_eq!(
            load_address(
                (&section, None),
                &Overlay::default(),
                &[],
                (None, None, true),
                (None, Some((0x8000, 0x1001)), None),
                (false, true, false),
                (0, 1),
            ),
            section.addr
        );
    }
    section.flags = 3;
    for (address, gnu, lld) in [(0x8008, 0x1010, 0x1009), (0x7ff8, 0x7ff8, 0xff9)] {
        section.addr = address;
        for (flavor, expected) in [(false, gnu), (true, lld)] {
            assert_eq!(
                load_address(
                    (&section, None),
                    &Overlay::default(),
                    &[],
                    (None, None, false),
                    (None, Some((0x8000, 0x1001)), None),
                    (false, flavor, false),
                    (0, 1)
                ),
                expected
            );
            // Explicit AT retains precedence over both inherited policies.
            assert_eq!(
                load_address(
                    (&section, None),
                    &Overlay::default(),
                    &[],
                    (None, None, false),
                    (Some(0x9001), Some((0x8000, 0x1001)), None),
                    (false, flavor, false),
                    (0, 1)
                ),
                0x9001
            );
        }
    }
    for address in [0, 0x30000000] {
        section.addr = address;
        let region = bald_script_symbol_types::snapshots::Region {
            name: "FLASH".into(),
            origin: 0x8000000,
            length: 0x10000,
            cursor: 0x8000033,
        };
        let overlay = Overlay { group: Some(7), interrupted: true, ..Default::default() };
        for align_with_input in [false, true] {
            let description = bald_script_sections::OutputSection {
                overlay: Some(7),
                lma_region: Some("FLASH".into()),
                align_with_input,
                ..Default::default()
            };
            assert_eq!(
                load_address(
                    (&section, Some(&description)),
                    &overlay,
                    std::slice::from_ref(&region),
                    (None, Some(0), true),
                    (None, None, None),
                    (false, false, false),
                    (3, 8),
                ),
                if align_with_input { 0x8000036 } else { 0x8000038 },
            );
        }
    }
}

#[test]
fn backwards_warning_is_deduplicated_and_requires_inherited_non_overlay_placement() {
    use bald_layout_script_output::pass::warn_inherited_backwards;
    let section = OutputSection {
        mbind_node: 0,
        name: b".data".as_slice().into(),
        flags: 3,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 1,
        entsize: 0,
        addr: 0x20005,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: BackendMetadata::NONE,
        script_input_policy: ScriptInputPolicy::NONE,
    };
    let script = bald_script_sections::Sections::default();
    for _ in 0..3 {
        warn_inherited_backwards(&script, (&section, None), &Overlay::default(), (None, None, Some((0x20008, 0x1108))));
    }
    assert_eq!(script.lazy_warnings.take(), ["dot moved backwards before `.data'"]);
    warn_inherited_backwards(&script, (&section, None), &Overlay::default(), (None, None, Some((0x20008, 0x20008))));
    warn_inherited_backwards(
        &script,
        (&section, None),
        &Overlay::default(),
        (Some(0x30000), None, Some((0x20008, 0x1108))),
    );
    warn_inherited_backwards(&script, (&section, None), &Overlay::default(), (None, Some(0), Some((0x20008, 0x1108))));
    let output = bald_script_sections::OutputSection { overlay: Some(7), ..Default::default() };
    warn_inherited_backwards(
        &script,
        (&section, Some(&output)),
        &Overlay { group: Some(7), ..Default::default() },
        (None, None, Some((0x20008, 0x1108))),
    );
    assert!(script.lazy_warnings.take().is_empty());
}
