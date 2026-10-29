use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};

#[test]
fn gnu_provide_hidden_runs_with_other_selected_providers() {
    let mut script = bald_script_parse::parse_linking_for(
        "HIDDEN(b = 2); PROVIDE(c = 3); PROVIDE_HIDDEN(d = 4);",
        None,
        false,
        false,
    )
    .unwrap()
    .sections
    .unwrap();
    script.default_precedes = true;
    let provided = script
        .effective_assignments()
        .filter(|a| a.provide)
        .map(|a| a.id)
        .collect();
    let (pass, _) = bald_layout_script_walk::one_pass(
        &mut [],
        &mut [],
        &PassInputs {
            reserved_loads: 0,
            empty_retention: Default::default(),
            reuse: None,
            layout: ScriptLayoutInputs {
                sections: &script,
                early_defined: None,
                order: &[],
                script_dots: &[],
                object_symbols: &Default::default(),
                provided_symbols: &provided,
                base: 0,
                page: 4096,
                segments: bald_layout_placement::SegmentRules {
                    separate_code: false,
                    lld: bald_layout_placement::LldSegments::when(false, false, None),
                    paging: bald_layout_placement::Paging::Demand,
                },
                headerless: true,
                load_headers: false,
                always_made: &[],
            },
            plans: &[],
            anchors: &[],
            dots: &Default::default(),
            previous_sections: &Default::default(),
            previous_relro_len: None,
            previous_symbols: None,
            headers_size: 64,
            assign_addresses: true,
            relocatable: false,
            lld: false,
            injected_tails: &[],
            linker_made: &[],
        },
        bald_elf_types::Arch::X86_64,
    )
    .unwrap();
    assert_eq!(pass.symbols[b"b".as_slice()], 2);
    assert_eq!(pass.symbols[b"c".as_slice()], 3);
    assert_eq!(pass.symbols[b"d".as_slice()], 4);
}
