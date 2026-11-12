use super::apply;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_script_state::{PassResult, Replayed};
use bald_layout_script_types::OutSecs;
use bald_script_env::SectionRef;
use bald_script_expr::eval::SymbolSection;
use std::num::NonZeroU32;
#[test]
fn default_bounds_replace_only_final_definitions_and_skip_appended_sections() {
    let mut outputs = OutSecs::default();
    let mut order = Vec::new();
    for (name, address, size, kind, command) in [
        (b".text".as_slice(), 0x401000, 32, SHT_PROGBITS, None),
        (b".data".as_slice(), 0x402000, 4, SHT_PROGBITS, None),
        (b".bss".as_slice(), 0x402004, 8, SHT_NOBITS, None),
        (b"data".as_slice(), 0x800000, 4, SHT_PROGBITS, NonZeroU32::new(1)),
    ] {
        let id = outputs.add_unique(name, SHF_ALLOC | SHF_WRITE, kind);
        let output = &mut outputs.secs[id];
        output.addr = address;
        output.size = size;
        output.script_command = command;
        order.push(id);
    }
    let mut script = bald_script_parse::parse("end = ABSOLUTE(0x1234);").unwrap().sections.unwrap();
    script.default_precedes = true;
    let mut pass = PassResult {
        address_diagnostics: Vec::new(),
        segments: Vec::new(),
        file_offset: 0,
        image_end: 0,
        symbols: [b"_end".as_slice(), b"_edata", b"__bss_start", b"alias", b"end"]
            .into_iter()
            .map(|name| (name.to_vec(), 0x1234))
            .collect(),
        symbol_sections: Default::default(),
        relro: None,
        replayed: Replayed::default(),
        regions: Vec::new(),
        assigned_regions: Vec::new(),
        assertion_failures: Vec::new(),
    };
    apply(&script, &outputs.secs, &order, (Arch::X86_64, 0x1000, true), &mut pass, None);
    assert_eq!(pass.symbols[b"_end".as_slice()], 0x402010);
    assert_eq!(pass.symbols[b"_edata".as_slice()], 0x402004);
    assert_eq!(pass.symbols[b"__bss_start".as_slice()], 0x402004);
    assert_eq!(pass.symbols[b"alias".as_slice()], 0x1234);
    assert_eq!(pass.symbols[b"end".as_slice()], 0x1234);
    assert_eq!(
        pass.symbol_sections[b"_end".as_slice()],
        SymbolSection::Section(SectionRef::Output(order[2].index() as u32))
    );
    outputs.secs[order[2].index()].addr = 0x500000;
    apply(&script, &outputs.secs, &order, (Arch::X86_64, 0x1000, true), &mut pass, None);
    // The default assignment precedes .bss's own fixed-address override.
    assert_eq!(pass.symbols[b"__bss_start".as_slice()], 0x402004);
    assert_eq!(pass.symbols[b"_end".as_slice()], 0x500008);
    let mut code = outputs.secs[..1].to_vec();
    code[0].flags = SHF_ALLOC;
    for (page, separate, expected) in [(0x1000, true, 0x402000), (0x2000, true, 0x402000), (0x1000, false, 0x402020)] {
        apply(&script, &code, &order[..1], (Arch::X86_64, page, separate), &mut pass, None);
        assert_eq!(pass.symbols[b"_edata".as_slice()], expected);
        assert_eq!(pass.symbols[b"__bss_start".as_slice()], expected);
        assert_eq!(pass.symbols[b"_end".as_slice()], expected);
        assert_eq!(pass.symbols[b"alias".as_slice()], 0x1234);
    }
    for lld in [false, true] {
        script.default_precedes = lld;
        script.lld = lld;
        pass.symbols.insert(b"_end".to_vec(), 0x1234);
        apply(&script, &outputs.secs, &order, (Arch::X86_64, 0x1000, true), &mut pass, None);
        assert_eq!(pass.symbols[b"_end".as_slice()], 0x1234);
    }
}

#[test]
fn early_tail_walks_empty_large_descriptions_without_changing_owner() {
    let mut outputs = OutSecs::default();
    let text = outputs.add_unique(b".text", SHF_ALLOC, SHT_PROGBITS);
    outputs.secs[text].addr = 0x401000;
    outputs.secs[text].size = 12;
    let data = outputs.add_unique(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    outputs.secs[data].addr = 0x402000;
    outputs.secs[data].size = 4;
    for (arch, page, tail) in
        [(Arch::X86_64, 0x1000, 0x404008), (Arch::X86_64, 0x2000, 0x406008), (Arch::X86, 0x1000, 0x402004)]
    {
        let cursors = super::cursor(&outputs.secs, &[text, data], (arch, page, true));
        assert_eq!(cursors.tail.value, tail);
        assert_eq!(cursors.tail.owner, Some(data));
    }
    outputs.secs[data].size = 0x1000;
    assert_eq!(super::cursor(&outputs.secs, &[text, data], (Arch::X86_64, 0x1000, true)).tail.value, 0x403000);
    let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    outputs.secs[bss].addr = 0x403000;
    outputs.secs[bss].size = 8;
    let cursors = super::cursor(&outputs.secs, &[text, data, bss], (Arch::X86_64, 0x1000, true));
    assert_eq!(cursors.tail.value, 0x405008);
    assert_eq!(cursors.tail.owner, Some(bss));
    let large = outputs.add_unique(b".lrodata", SHF_ALLOC, SHT_PROGBITS);
    outputs.secs[large].addr = 0x404008;
    outputs.secs[large].size = 4;
    let cursors = super::cursor(&outputs.secs, &[text, data, bss, large], (Arch::X86_64, 0x1000, true));
    assert_eq!(cursors.tail.value, 0x405010);
    assert_eq!(cursors.tail.owner, Some(large));
}

#[test]
fn positional_entry_distinguishes_early_tail_and_leading_command_phases() {
    use bald_layout_script_state::Event;
    use bald_script_symbol_types::offsets::DotSections;
    let binding = super::Binding { value: 0x402008, owner: None };
    let mut cursor = super::DefaultCursor {
        entry: Default::default(),
        queries: Default::default(),
        exec: binding,
        file: binding,
        bss: binding,
        image: binding,
        tail: super::Binding { value: 0x404008, ..binding },
    };
    for (body, expected) in [
        (".data : { target = .; }", vec![Some(0x404008)]),
        ("before = .; .data : { target = .; } after = .;", vec![Some(0x402008), Some(0), None]),
        ("before = .; .data ALIGN(0x1000) : { target = .; }", vec![Some(0x402008), Some(0)]),
        ("before = .; . = 0x500000; .data : { target = .; }", vec![Some(0x402008), Some(0), None]),
        (".data : { target = .; } . = 0x500000;", vec![Some(0x404008), None]),
        (".text : { *(.text) } .data ALIGN(0x1000) : { target = .; }", vec![Some(0x404008), Some(0)]),
        (".text : { *(.text) } .data : { target = .; }", vec![Some(0x404008), Some(0x404008)]),
        ("target = .;", vec![Some(0)]),
        ("/* CLI */ before = .; after = .; .text : { *(.text) }", vec![Some(0), None, Some(0x404008)]),
    ] {
        let mut script = bald_script_parse::parse(&format!("SECTIONS {{ {body} }}")).unwrap().sections.unwrap();
        if body.starts_with("/* CLI */") {
            script.cli_defined.command(0);
            script.cli_defined.command(1);
        }
        cursor.prepare(&script);
        let mut pending = true;
        let mut dots = DotSections::default();
        let actual: Vec<_> = (0..script.commands().len())
            .map(|index| cursor.enter(Event::Command(index), &mut dots, &mut pending))
            .collect();
        assert_eq!(actual, expected, "{body}");
    }
}

#[test]
fn absent_default_address_overrides_affect_only_the_sizing_cursor() {
    let mut script = bald_script_parse::parse("SECTIONS { .data : { target = .; } }").unwrap().sections.unwrap();
    script.default_precedes = true;
    let mut outputs = OutSecs::default();
    let text = outputs.add_unique(b".text", SHF_ALLOC, SHT_PROGBITS);
    outputs.secs[text].addr = 0x401000;
    outputs.secs[text].size = 12;
    let data = outputs.add_unique(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    outputs.secs[data].addr = 0x402000;
    outputs.secs[data].size = 4;
    for (arch, address, tail, image) in [
        (Arch::X86_64, 0x403000, 0x403000, 0x402008),
        (Arch::X86_64, 0x403001, 0x405008, 0x402008),
        (Arch::X86, 0x403000, 0x403000, 0x402004),
        (Arch::X86, 0x403001, 0x403004, 0x402004),
    ] {
        let mut overrides = script.overrides().clone();
        overrides.sections = vec![(".bss".into(), address)];
        script.set_overrides(overrides);
        let cursor = super::positional(&script, &outputs.secs, &[text, data], (arch, 0x1000, false)).unwrap();
        assert_eq!(cursor.tail.value, tail);
        assert_eq!(cursor.image.value, image);
        assert_eq!(cursor.tail.owner, Some(data));
    }
}

#[test]
fn final_insert_default_binding_keeps_an_aligned_marker_after_header_removal() {
    let mut script =
        bald_script_parse::parse("SECTIONS { .image_end ALIGN(0x1000) : { image_end = .; } } INSERT AFTER .bss;")
            .unwrap()
            .sections
            .unwrap();
    script.default_precedes = true;
    let mut outputs = OutSecs::default();
    let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    outputs.secs[bss].addr = 0x4020;
    outputs.secs[bss].size = 0x180;
    let marker = outputs.get_script_sec(b".image_end", SHF_WRITE, SHT_PROGBITS, 0);
    outputs.secs[marker].addr = 0x5000;
    let mut pass = PassResult {
        address_diagnostics: Vec::new(),
        segments: Vec::new(),
        file_offset: 0,
        image_end: 0x41a0,
        symbols: [(b"_end".to_vec(), 0x41a0)].into_iter().collect(),
        symbol_sections: Default::default(),
        relro: None,
        replayed: Replayed::default(),
        regions: Vec::new(),
        assigned_regions: Vec::new(),
        assertion_failures: Vec::new(),
    };
    for order in [vec![bss, marker], vec![bss]] {
        pass.symbols.insert(b"_end".to_vec(), 0x41a0);
        apply(&script, &outputs.secs, &order, (Arch::X86_64, 0x1000, true), &mut pass, None);
        assert_eq!(pass.symbols[b"_end".as_slice()], 0x5000);
    }
}

#[test]
fn absent_insert_header_cursor_survives_final_default_symbol_refresh() {
    let mut script =
        bald_script_parse::parse("SECTIONS { .image_end ALIGN(0x1000) : { image_end = .; } } INSERT AFTER .bss;")
            .unwrap()
            .sections
            .unwrap();
    assert!(!script.default_precedes);
    let mut outputs = OutSecs::default();
    let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    outputs.secs[bss].addr = 0x4020;
    outputs.secs[bss].size = 0x180;
    let mut pass = PassResult {
        address_diagnostics: Vec::new(),
        segments: Vec::new(),
        file_offset: 0,
        image_end: 0x41a0,
        symbols: [(b"_end".to_vec(), 0x41a0), (b"image_end".to_vec(), 0x5000)].into_iter().collect(),
        symbol_sections: Default::default(),
        relro: None,
        replayed: Replayed::default(),
        regions: Vec::new(),
        assigned_regions: Vec::new(),
        assertion_failures: Vec::new(),
    };
    // Match the actual GNU binning path: no .image_end output record exists.
    pass.replayed.empty.remember(b".image_end", (0x5000, 1), true);
    for preceding in [false, true] {
        script.default_precedes = preceding;
        pass.symbols.remove(b"_end".as_slice());
        if preceding {
            pass.symbols.insert(b"_end".to_vec(), 0x41a0);
        }
        apply(&script, &outputs.secs, &[bss], (Arch::X86_64, 0x1000, true), &mut pass, None);
        assert_eq!(pass.symbols[b"_end".as_slice()], 0x5000, "default_precedes={preceding}");
        assert_eq!(pass.symbols[b"image_end".as_slice()], 0x5000);
    }
}
