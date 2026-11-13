use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS, SHT_NOTE, SHT_PROGBITS};
use bald_layout_script_types::OutSecs;

#[test]
fn named_holds_created_by_orphans_and_fallback_cursors_follow_gnu_ld() {
    // GNU 2.44: a NOTE chooses an existing named .rodata hold, even when
    // that hold was itself orphaned. Distinct classes retain separate
    // insertion cursors when both fall back to the .text statement.
    for (names, expected) in [
        (vec![".note.x", ".foo"], vec![".foo", ".note.x"]),
        (vec![".foo", ".note.x"], vec![".note.x", ".foo"]),
        (vec![".rodata", ".note.x"], vec![".rodata", ".note.x"]),
        (vec![".note.x", ".rodata"], vec![".rodata", ".note.x"]),
        (vec![".note.x", ".eh_frame"], vec![".eh_frame", ".note.x"]),
        (vec![".rodata", ".foo", ".note.x"], vec![".rodata", ".foo", ".note.x"]),
        (vec![".foo", ".rodata", ".note.x"], vec![".foo", ".rodata", ".note.x"]),
    ] {
        let script =
            bald_script_parse::parse("SECTIONS { .text : { *(.text) } .bss : { *(.bss) } }").unwrap().sections.unwrap();
        let mut outputs = OutSecs::default();
        let text = outputs.get_script_sec(b".text", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS, 0);
        let bss = outputs.get_script_sec(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS, 1);
        outputs.secs[text].size = 1;
        let mut types = Vec::new();
        for name in &names {
            let kind = if name.starts_with(".note") { SHT_NOTE } else { SHT_PROGBITS };
            let section = outputs.get_sec(name.as_bytes(), SHF_ALLOC, kind);
            outputs.secs[section].size = if kind == SHT_NOTE { 12 } else { 4 };
            types.push((section, kind));
        }
        let anchors = bald_layout_script_orphans::positions(
            &script,
            &outputs.secs,
            &vec![true; outputs.secs.len()],
            &[Some(text.index()), Some(bss.index())],
            false,
            &types,
            &[],
            Arch::X86_64,
        );
        let mut actual: Vec<_> = types.iter().map(|(id, _)| *id).collect();
        actual.sort_by_key(|id| anchors[id.index()]);
        assert_eq!(
            actual.iter().map(|id| std::str::from_utf8(&outputs.secs[*id].name).unwrap()).collect::<Vec<_>>(),
            expected,
            "input={names:?}"
        );
    }
}
