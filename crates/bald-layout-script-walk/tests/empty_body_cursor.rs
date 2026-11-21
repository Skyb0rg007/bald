use bald_elf_types::Arch;
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_layout_script_types::OutSecs;
use bald_output_section_bits::BackendMetadata;

#[test]
fn empty_backend_orphans_preserve_an_addressed_bodys_assignment_cursor() {
    for (separator, expected, after) in
        [("", 0x1004, None), ("after = .;", 0x5000, Some(0x5000)), (". += 2; after = .;", 0x5004, Some(0x5002))]
    {
        let script = bald_script_parse::parse(&format!(
            "SECTIONS {{ .text 0x1000 : {{ *(.text) }} .empty 0x5000 : {{ body = .; }} \
             {separator} .tail : {{ *(.tail) }} }}"
        ))
        .unwrap()
        .sections
        .unwrap();
        let tail_command = script
            .commands()
            .iter()
            .position(|command| command.output().is_some_and(|output| output.name == ".tail"))
            .unwrap();
        let mut outputs = OutSecs::default();
        let text = outputs.get_script_sec(b".text", 6, 1, 0);
        let tail = outputs.get_script_sec(b".tail", 3, 1, tail_command);
        let backend = outputs.add_unique(b".got", 3, 1);
        outputs.secs[text].size = 1;
        outputs.secs[tail].size = 4;
        outputs.secs[tail].align = 4;
        outputs.secs[backend].backend_metadata = BackendMetadata::generated(8, true);
        let order = [text, backend, tail];
        // The absent backend is between the removed description and any
        // following assignment; it must preserve both available cursors.
        let anchors = [0, tail_command as i64, 1];
        let (pass, _) = bald_layout_script_walk::one_pass(
            &mut outputs.secs,
            &mut [],
            &PassInputs {
                reserved_loads: 0,
                empty_retention: Default::default(),
                reuse: None,
                layout: ScriptLayoutInputs {
                    by_command: &[],
                    sections: &script,
                    early_defined: None,
                    order: &order,
                    script_dots: &[],
                    object_symbols: &Default::default(),
                    provided_symbols: &Default::default(),
                    base: 0,
                    page: 4096,
                    segments: bald_layout_placement::SegmentRules::gnu(true),
                    headerless: false,
                    load_headers: false,
                    always_made: &[(b".got", 3)],
                },
                plans: &[],
                anchors: &anchors,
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
            Arch::X86_64,
        )
        .unwrap();
        assert_eq!(outputs.secs[tail].addr, expected, "{separator}");
        assert_eq!(pass.symbols[b"body".as_slice()], 0x5000, "{separator}");
        if let Some(after) = after {
            assert_eq!(pass.symbols[b"after".as_slice()], after, "{separator}");
        }
    }
}
