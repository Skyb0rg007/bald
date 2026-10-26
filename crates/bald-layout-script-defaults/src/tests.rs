use super::apply;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_script_state::{PassResult, Replayed};
use bald_layout_script_types::OutSecs;
use bald_script_expr::{SectionRef, eval::SymbolSection};
use bald_script_sections::Sections;
use std::num::NonZeroU32;
#[test]
fn default_bounds_replace_only_final_definitions_and_skip_appended_sections() {
    let mut outputs = OutSecs::default();
    let mut order = Vec::new();
    for (name, address, size, kind, command) in [
        (b".text".as_slice(), 0x401000, 32, SHT_PROGBITS, None),
        (b".data".as_slice(), 0x402000, 4, SHT_PROGBITS, None),
        (b".bss".as_slice(), 0x402004, 8, SHT_NOBITS, None),
        (
            b"data".as_slice(),
            0x800000,
            4,
            SHT_PROGBITS,
            NonZeroU32::new(1),
        ),
    ] {
        let id = outputs.add_unique(name, SHF_ALLOC | SHF_WRITE, kind);
        let output = &mut outputs.secs[id.index()];
        output.addr = address;
        output.size = size;
        output.script_command = command;
        order.push(id);
    }
    let mut script = Sections::default();
    script.default_precedes = true;
    let mut pass = PassResult {
        segments: Vec::new(),
        file_offset: 0,
        image_end: 0,
        symbols: [
            b"_end".as_slice(),
            b"_edata",
            b"__bss_start",
            b"alias",
            b"end",
        ]
        .into_iter()
        .map(|name| (name.to_vec(), 0x1234))
        .collect(),
        symbol_sections: Default::default(),
        relro: None,
        replayed: Replayed::default(),
        regions: Vec::new(),
        assertion_failures: Vec::new(),
    };
    apply(
        &script,
        &outputs.secs,
        &order,
        (Arch::X86_64, 0x1000, true),
        &mut pass,
    );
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
    apply(
        &script,
        &outputs.secs,
        &order,
        (Arch::X86_64, 0x1000, true),
        &mut pass,
    );
    // The default assignment precedes .bss's own fixed-address override.
    assert_eq!(pass.symbols[b"__bss_start".as_slice()], 0x402004);
    assert_eq!(pass.symbols[b"_end".as_slice()], 0x500008);
    let mut code = outputs.secs[..1].to_vec();
    code[0].flags = SHF_ALLOC;
    for (page, separate, expected) in [
        (0x1000, true, 0x402000),
        (0x2000, true, 0x402000),
        (0x1000, false, 0x402020),
    ] {
        apply(
            &script,
            &code,
            &order[..1],
            (Arch::X86_64, page, separate),
            &mut pass,
        );
        assert_eq!(pass.symbols[b"_edata".as_slice()], expected);
        assert_eq!(pass.symbols[b"__bss_start".as_slice()], expected);
        assert_eq!(pass.symbols[b"_end".as_slice()], expected);
        assert_eq!(pass.symbols[b"alias".as_slice()], 0x1234);
    }
    for lld in [false, true] {
        script.default_precedes = lld;
        script.lld = lld;
        pass.symbols.insert(b"_end".to_vec(), 0x1234);
        apply(
            &script,
            &outputs.secs,
            &order,
            (Arch::X86_64, 0x1000, true),
            &mut pass,
        );
        assert_eq!(pass.symbols[b"_end".as_slice()], 0x1234);
    }
}

#[test]
fn early_tail_walks_empty_large_descriptions_without_changing_owner() {
    let mut outputs = OutSecs::default();
    let text = outputs.add_unique(b".text", SHF_ALLOC, SHT_PROGBITS);
    outputs.secs[text.index()].addr = 0x401000;
    outputs.secs[text.index()].size = 12;
    let data = outputs.add_unique(b".data", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
    outputs.secs[data.index()].addr = 0x402000;
    outputs.secs[data.index()].size = 4;
    for (arch, page, tail) in [
        (Arch::X86_64, 0x1000, 0x404008),
        (Arch::X86_64, 0x2000, 0x406008),
        (Arch::X86, 0x1000, 0x402004),
    ] {
        let cursors = super::cursor(&outputs.secs, &[text, data], (arch, page, true));
        assert_eq!(cursors.tail.value, tail);
        assert_eq!(cursors.tail.owner, Some(data));
    }
    outputs.secs[data.index()].size = 0x1000;
    assert_eq!(
        super::cursor(&outputs.secs, &[text, data], (Arch::X86_64, 0x1000, true))
            .tail
            .value,
        0x403000
    );
    let bss = outputs.add_unique(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
    outputs.secs[bss.index()].addr = 0x403000;
    outputs.secs[bss.index()].size = 8;
    let cursors = super::cursor(
        &outputs.secs,
        &[text, data, bss],
        (Arch::X86_64, 0x1000, true),
    );
    assert_eq!(cursors.tail.value, 0x405008);
    assert_eq!(cursors.tail.owner, Some(bss));
    let large = outputs.add_unique(b".lrodata", SHF_ALLOC, SHT_PROGBITS);
    outputs.secs[large.index()].addr = 0x404008;
    outputs.secs[large.index()].size = 4;
    let cursors = super::cursor(
        &outputs.secs,
        &[text, data, bss, large],
        (Arch::X86_64, 0x1000, true),
    );
    assert_eq!(cursors.tail.value, 0x405010);
    assert_eq!(cursors.tail.owner, Some(large));
}
