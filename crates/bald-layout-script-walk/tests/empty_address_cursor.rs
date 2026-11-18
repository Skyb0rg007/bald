use bald_elf_types::Arch;
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_layout_script_types::{OutSecs, ScriptSecPlan};
use bald_output_section_bits::{BackendMetadata, HostedInputs};

#[test]
fn empty_backend_orphans_preserve_removed_address_sizing_and_live_cursors() {
    for headerless in [false, true] {
        for hosted in [false, true] {
            for (marker, address, expected, symbol) in [
                ("", ". + 0x30", 0x5030, None),
                ("marker = .;", ". + 0x30", 0x5030, Some(0x1001)),
                (". = . + 7; marker = .;", ". + 0x30", 0x5037, Some(0x1008)),
                ("", "ALIGN(16)", 0x5000, None),
                ("", "", 0x1001, None),
                ("marker = .;", "", 0x5000, Some(0x1001)),
            ] {
                let script = bald_script_parse::parse(&format!(
                    "SECTIONS {{ .text 0x1000 : {{ *(.text) }} .s0 0x5000 : {{ *(.s0) }} \
                     {marker} .s1 {address} : {{ *(.s1) }} }}"
                ))
                .unwrap()
                .sections
                .unwrap();
                let tail_command = script
                    .commands()
                    .iter()
                    .position(|command| command.output().is_some_and(|output| output.name == ".s1"))
                    .unwrap();
                let mut outputs = OutSecs::default();
                let text = outputs.get_script_sec(b".text", 6, 1, 0);
                let empty = outputs.get_script_sec(b".s0", 2, 1, 1);
                let tail = outputs.get_script_sec(b".s1", 3, 1, tail_command);
                let backend = outputs.add_unique(b".got", 3, 1);
                outputs.secs[text].size = 1;
                outputs.secs[tail].size = 4;
                outputs.secs[empty].inputs = if hosted { HostedInputs::ORDINARY } else { HostedInputs::NONE };
                outputs.secs[backend].inputs = HostedInputs::NONE;
                outputs.secs[backend].backend_metadata = BackendMetadata::generated(8, true);
                let plans = [ScriptSecPlan {
                    input_policy: 0,
                    memory_eligible: false,
                    zero_contents: false,
                    address_sensitive: false,
                    out_sec: empty,
                    subalign: None,
                    items: Vec::new(),
                    order_groups: Vec::new(),
                }];
                let order = if hosted { vec![text, empty, backend, tail] } else { vec![text, backend, tail] };
                // The generated orphan follows the removed description and any
                // intervening assignments, as in the complete binning replay.
                let anchors = [0, 1, tail_command as i64, tail_command as i64 - 1];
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
                            headerless,
                            load_headers: false,
                            always_made: &[(b".got", 3)],
                        },
                        plans: &plans,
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
                assert_eq!(outputs.secs[tail].addr, expected, "hosted={hosted} raw={headerless} {marker} {address}");
                if let Some(symbol) = symbol {
                    assert_eq!(pass.symbols[b"marker".as_slice()], symbol);
                }
            }
        }
    }
}
