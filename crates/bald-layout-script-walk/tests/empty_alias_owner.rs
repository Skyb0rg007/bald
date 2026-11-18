use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_layout_script_types::{OutSecs, ScriptSecPlan};
use bald_script_env::SectionRef;
use bald_script_expr::eval::SymbolSection;

#[test]
fn empty_body_aliases_keep_the_measured_base_until_the_next_owner_arrives() {
    for kind in [SHT_PROGBITS, SHT_NOBITS] {
        let script = bald_script_parse::parse(
            "SECTIONS { .text : { *(.text) } .data : { start = .; alias = start; shifted = alias + 7; } .tail : { *(.tail) } }",
        ).unwrap().sections.unwrap();
        let mut outputs = OutSecs::default();
        let text = outputs.get_script_sec(b".text", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS, 0);
        let data = outputs.get_script_sec(b".data", SHF_ALLOC | SHF_WRITE, kind, 1);
        let tail = outputs.get_script_sec(b".tail", SHF_ALLOC | SHF_WRITE, SHT_NOBITS, 2);
        outputs.secs[text].addr = 0x8000000;
        outputs.secs[text].size = 4;
        outputs.secs[data].addr = 0x20000000;
        outputs.secs[tail].addr = 0x20000000;
        outputs.secs[tail].size = 4;
        let plans = [ScriptSecPlan {
            input_policy: 0,
            memory_eligible: false,
            zero_contents: false,
            address_sensitive: false,
            out_sec: data,
            subalign: None,
            items: Vec::new(),
            order_groups: Vec::new(),
        }];
        let (pass, _) = bald_layout_script_walk::one_pass(
            &mut outputs.secs,
            &mut [],
            &PassInputs {
                reserved_loads: 0,
                empty_retention: Default::default(),
                reuse: None,
                layout: ScriptLayoutInputs {
                    by_command: &[],
                    early_defined: None,
                    sections: &script,
                    order: &[text, data, tail],
                    script_dots: &[],
                    object_symbols: &Default::default(),
                    provided_symbols: &Default::default(),
                    base: 0x400000,
                    page: 4096,
                    segments: bald_layout_placement::SegmentRules::gnu(true),
                    headerless: false,
                    load_headers: false,
                    always_made: &[],
                },
                plans: &plans,
                anchors: &[],
                dots: &Default::default(),
                previous_sections: &Default::default(),
                previous_relro_len: None,
                previous_symbols: None,
                headers_size: 0,
                assign_addresses: false,
                relocatable: false,
                lld: false,
                injected_tails: &[],
                linker_made: &[],
            },
            Arch::X86_64,
        )
        .unwrap();
        for (name, value) in [(b"start".as_slice(), 0x20000000), (b"alias", 0x20000000), (b"shifted", 0x20000007)] {
            assert_eq!(pass.symbols[name], value);
            // Temporary ownership must still resolve to the surviving writable section.
            assert_eq!(pass.symbol_sections[name], SymbolSection::DotIn(SectionRef::Output(tail.index() as u32)));
        }
    }
}
