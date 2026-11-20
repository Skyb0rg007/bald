use bald_elf_types::Arch;
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_layout_script_types::OutSecs;

#[test]
fn absent_descriptions_preserve_a_removed_sections_two_cursors() {
    for between in ["", ".unused : { *(.missing) }", ".unused : { PROVIDE(unused = .); *(.missing) }"] {
        for (separator, expected, marker) in
            [("", 0x8008, None), ("marker = .;", 0x9000, Some(0x8001)), (". += 2; marker = .;", 0x9008, Some(0x8003))]
        {
            let script = bald_script_parse::parse(&format!(
                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .empty 0x9000 : {{ *(.missing) }} \
                 {between} {separator} .bss : {{ *(.bss) }} }}"
            ))
            .unwrap()
            .sections
            .unwrap();
            let tail_command = script
                .commands()
                .iter()
                .position(|command| command.output().is_some_and(|output| output.name == ".bss"))
                .unwrap();
            let mut outputs = OutSecs::default();
            let text = outputs.get_script_sec(b".text", 6, 1, 0);
            let bss = outputs.get_script_sec(b".bss", 3, 8, tail_command);
            outputs.secs[text].size = 1;
            outputs.secs[bss].size = 4;
            outputs.secs[bss].align = 8;
            let order = [text, bss];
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
                        segments: bald_layout_placement::SegmentRules::gnu(false),
                        headerless: false,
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
                Arch::X86_64,
            )
            .unwrap();
            assert_eq!(outputs.secs[bss].addr, expected, "{between} {separator}");
            if let Some(marker) = marker {
                assert_eq!(pass.symbols[b"marker".as_slice()], marker, "{between} {separator}");
            }
        }
    }
}
