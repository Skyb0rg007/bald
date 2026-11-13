use bald_layout_script_types::OutSecs;
use bald_script_sections::Command;
fn hosted(program: &str, kind: u32) -> (bald_script_sections::Sections, OutSecs, Vec<Option<usize>>) {
    let sc = bald_script_parse::parse(&format!("SECTIONS {{ {program} }}")).unwrap().sections.unwrap();
    let mut out = OutSecs::default();
    let mut by = vec![None; sc.commands().len()];
    for (i, c) in sc.commands().iter().enumerate() {
        if let Command::Output(o) = c {
            let n = o.name.as_bytes();
            let t = if n.starts_with(b".keep") {
                SHT_NOTE
            } else if n == b".host" {
                kind
            } else {
                SHT_PROGBITS
            };
            let flags = if n == b".text" {
                SHF_ALLOC | SHF_EXECINSTR
            } else if matches!(n, b".tail" | b".between") {
                0
            } else {
                SHF_ALLOC
            };
            let id = out.get_script_sec(n, flags, t, i);
            out.secs[id].size = if t == SHT_NOTE { 20 } else { 1 };
            out.secs[id].align = if n == b".keepb" {
                8
            } else if t == SHT_NOTE {
                4
            } else {
                1
            };
            by[i] = Some(id.index());
        }
    }
    (sc, out, by)
}
#[test]
fn notes_use_text_until_an_interp_or_rodata_hold_exists() {
    for kind in [SHT_PROGBITS, SHT_NOTE] {
        let (sc, mut out, by) =
            hosted(".text : { *(.text) } .host : { BYTE(1); *(.metadata) } .tail : { BYTE(2); }", kind);
        let n = out.add_unique(b".note.sample", SHF_ALLOC, SHT_NOTE);
        out.secs[n].size = 20;
        out.secs[n].align = 4;
        let types = vec![
            (bald_layout_merge_types::OutputSectionId::from_u32(0), SHT_PROGBITS),
            (bald_layout_merge_types::OutputSectionId::from_u32(1), kind),
            (n, SHT_NOTE),
        ];
        let pos = bald_layout_script_orphans::positions(
            &sc,
            &out.secs,
            &vec![true; out.secs.len()],
            &by,
            false,
            &types,
            &[],
            Arch::X86_64,
        );
        assert_eq!(pos[n.index()].map(|p| p.0), Some(if kind == SHT_NOTE { 1 } else { 0 }), "hostkind={kind}");
    }
    let (sc, mut out, by) =
        hosted(".text : { *(.text) } .interp : { BYTE(1); } .host : { BYTE(2); } .tail : { BYTE(3); }", SHT_PROGBITS);
    let note = out.add_unique(b".note.sample", SHF_ALLOC, SHT_NOTE);
    out.secs[note].size = 20;
    out.secs[note].align = 4;
    let positions = bald_layout_script_orphans::positions(
        &sc,
        &out.secs,
        &vec![true; out.secs.len()],
        &by,
        false,
        &[(note, SHT_NOTE)],
        &[],
        Arch::X86_64,
    );
    assert_eq!(positions[note.index()].map(|position| position.0), Some(1));
}

#[test]
fn note_alignment_order_updates_the_shared_rodata_insertion_cursor() {
    for reverse in [false, true] {
        for separator in [false, true] {
            let sep = if separator { ".between : { BYTE(1); }" } else { "" };
            let (sc, mut out, by) = hosted(
                &format!(
                    ".text : {{ *(.text) }} .rodata : {{ *(.rodata) }} .keepa : {{ *(.a) }} {sep} .keepb : {{ *(.b) }} .tail : {{ BYTE(1); }}"
                ),
                SHT_PROGBITS,
            );
            let a = out.add_unique(b".note.a", SHF_ALLOC, SHT_NOTE);
            out.secs[a].size = 20;
            out.secs[a].align = 4;
            let b = out.add_unique(b".note.b", SHF_ALLOC, SHT_NOTE);
            out.secs[b].size = 20;
            out.secs[b].align = 64;
            let ro = out.add_unique(b".orphan.ro", SHF_ALLOC, SHT_PROGBITS);
            out.secs[ro].size = 1;
            let rw = out.add_unique(b".orphan.rw", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
            out.secs[rw].size = 1;
            let mut types: Vec<_> = by
                .iter()
                .flatten()
                .map(|&i| (bald_layout_merge_types::OutputSectionId::from_usize_unchecked(i), out.secs[i].sh_type))
                .collect();
            types.extend(if reverse { [(b, SHT_NOTE), (a, SHT_NOTE)] } else { [(a, SHT_NOTE), (b, SHT_NOTE)] });
            types.extend([(ro, SHT_PROGBITS), (rw, SHT_PROGBITS)]);
            let pos = bald_layout_script_orphans::positions(
                &sc,
                &out.secs,
                &vec![true; out.secs.len()],
                &by,
                false,
                &types,
                &[],
                Arch::X86_64,
            );
            let expected = if reverse && separator {
                2
            } else if separator {
                4
            } else {
                3
            };
            assert_eq!(
                pos[ro.index()].map(|p| p.0),
                Some(expected),
                "reverse={reverse} separator={separator} positions={pos:?}"
            );
            assert_eq!(pos[rw.index()].map(|position| position.0), Some(expected));
        }
    }
}
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOTE, SHT_PROGBITS};
