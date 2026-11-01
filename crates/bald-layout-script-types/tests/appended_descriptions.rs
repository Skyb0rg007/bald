use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_PROGBITS};
use bald_layout_script_types::OutSecs;

#[test]
fn appended_descriptions_and_defaults_are_distinct_in_either_creation_order() {
    for script_first in [false, true] {
        for name in [
            b".data".as_slice(),
            b".rodata",
            b".init_array",
            b".got",
            b".dynamic",
            b".interp",
            b".eh_frame",
            b".rela.dyn",
        ] {
            let mut out = OutSecs {
                append_descriptions: true,
                ..OutSecs::default()
            };
            let (default, appended) = if script_first {
                let a = out.get_script_sec(name, SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 7);
                (out.get_default_sec(name, SHF_ALLOC, SHT_PROGBITS), a)
            } else {
                let d = out.get_default_sec(name, SHF_ALLOC, SHT_PROGBITS);
                (
                    d,
                    out.get_script_sec(name, SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 7),
                )
            };
            assert_ne!(default, appended);
            assert_eq!(out.by_name[name], default);
            assert_eq!(out.by_command[&7], appended);
            assert_eq!(
                out.get_script_sec(name, SHF_ALLOC, SHT_PROGBITS, 7),
                appended
            );
            assert!(out.secs[default].script_index().is_none());
        }
    }
}

#[test]
fn late_synthetic_uses_default_identity() {
    for name in [
        b".got".as_slice(),
        b".dynamic",
        b".interp",
        b".eh_frame",
        b".rela.dyn",
    ] {
        let mut out = OutSecs {
            append_descriptions: true,
            ..OutSecs::default()
        };
        let script = out.get_script_sec(name, SHF_ALLOC, SHT_PROGBITS, 0);
        let generated = out.get_payload_sec(name, SHF_ALLOC, SHT_PROGBITS);
        assert_ne!(script, generated);
        assert_eq!(out.by_name[name], generated);
    }
}
