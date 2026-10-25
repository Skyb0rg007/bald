use bald_elf_types::{SHF_ALLOC, SHT_NOTE, SHT_PROGBITS};
use bald_layout_script_types::OutSecs;

#[test]
fn orphan_notes_are_separate_in_gnu_mode_and_progbits_in_lld_mode() {
    for count in [0, 255, 256, 512] {
        check_notes(count);
    }
}

fn check_notes(count: usize) {
    for reverse in [false, true] {
        let types = if reverse {
            [SHT_PROGBITS, SHT_NOTE]
        } else {
            [SHT_NOTE, SHT_PROGBITS]
        };
        for lld in [false, true] {
            let mut sections = OutSecs::default();
            for index in 0..count {
                let name = format!(".padding.{index}");
                sections.get_sec(name.as_bytes(), SHF_ALLOC, SHT_PROGBITS);
            }
            let first = sections.get_sec_for(b".note.mix", SHF_ALLOC, types[0], lld);
            let second = sections.get_sec_for(b".note.mix", SHF_ALLOC, types[1], lld);
            assert_eq!(first == second, lld);
            assert_eq!(
                sections.get_sec_for(b".note.mix", SHF_ALLOC, types[0], lld),
                first
            );
            assert_eq!(
                sections.get_sec_for(b".note.mix", SHF_ALLOC, types[1], lld),
                second
            );
            assert_eq!(sections.by_name[b".note.mix".as_slice()], first);
            if lld {
                assert_eq!(sections.secs[first.index()].sh_type, SHT_PROGBITS);
            }
        }
    }
}
