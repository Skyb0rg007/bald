use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_layout_script_types::OutSecs;
use bald_script_env::SectionRef;
use bald_script_expr::eval::SymbolSection;

#[test]
fn duplicate_bodies_observe_the_sizing_cursor_and_keep_the_actual_owner() {
    for (program, expected) in [
        (".data : { target = .; *(.data) } after = .;", 0x404010),
        (".data : { target = .; } after = .;", 0x404010),
        (
            ".data : { alias = .; target = alias; } after = .;",
            0x404010,
        ),
        (".data : { target = 7; } after = .;", 0x404017),
        ("before = .; .data : { target = .; } after = .;", 0),
        (
            ".text : { *(.text) } .data ALIGN(0x1000) : { target = .; } after = .;",
            0,
        ),
        (
            ".text : { alias = .; *(.text) } .data ALIGN(0x1000) : { target = .; } after = .;",
            0x405000,
        ),
        (".data : { target = .; } . = 0x500000; after = .;", 0x404010),
        (".extra : { target = .; }", 0x404010),
        (".marker 0x404010 : { target = .; }", 0x404010),
    ] {
        let mut script = bald_script_parse::parse(&format!("SECTIONS {{ {program} }}"))
            .unwrap()
            .sections
            .unwrap();
        script.default_precedes = true;
        let mut outputs = OutSecs::default();
        let mut order = Vec::new();
        for (name, flags, kind, address, size) in [
            (b".text".as_slice(), SHF_ALLOC, SHT_PROGBITS, 0x401000, 12),
            (
                b".data".as_slice(),
                SHF_ALLOC | SHF_WRITE,
                SHT_PROGBITS,
                0x402000,
                4,
            ),
            (
                b".bss".as_slice(),
                SHF_ALLOC | SHF_WRITE,
                SHT_NOBITS,
                0x402004,
                8,
            ),
        ] {
            let id = outputs.add_unique(name, flags, kind);
            outputs.secs[id].addr = address;
            outputs.secs[id].size = size;
            order.push(id);
        }
        let owner = if program.contains(".extra") || program.contains(".marker") {
            let probe = outputs.add_unique(b".probe", 0, SHT_PROGBITS);
            outputs.secs[probe].size = 16;
            order.push(probe);
            probe
        } else {
            order[2]
        };
        let (pass, _) = bald_layout_script_walk::one_pass(
            &mut outputs.secs,
            &mut [],
            &PassInputs {
                reserved_loads: 0,
                empty_retention: Default::default(),
                reuse: None,
                layout: ScriptLayoutInputs {
                    early_defined: None,
                    sections: &script,
                    order: &order,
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
                plans: &[],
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
        assert_eq!(pass.symbols[b"target".as_slice()], expected, "{program}");
        let actual_owner = match &pass.symbol_sections[b"target".as_slice()] {
            SymbolSection::BodyDot(owner)
            | SymbolSection::Section(owner)
            | SymbolSection::Input(owner)
            | SymbolSection::DotIn(owner) => Some(owner),
            SymbolSection::Absolute | SymbolSection::Dot => None,
        };
        assert_eq!(
            actual_owner,
            Some(&SectionRef::Output(owner.index() as u32)),
            "{program}"
        );
        if program.starts_with("before") {
            assert_eq!(pass.symbols[b"before".as_slice()], 0x402010);
        }
    }
}
