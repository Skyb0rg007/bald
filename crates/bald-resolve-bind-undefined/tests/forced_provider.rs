use bald_args_elf::{SymbolPolicy, UndefAction, Unresolved};
use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use bald_input_types::GlobalId;
use bald_resolve_bind_undefined::{Inputs, classify};
use bald_resolve_types::{Definition, Global, StrongReference};

fn weak_library() -> Vec<u8> {
    let mut bytes = vec![0u8; 440];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 3u16), (18, 62), (52, 64), (58, 64), (60, 3)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    for (index, kind, offset, size, link, width) in [(1, 3u32, 384u64, 3u64, 0u32, 0u64), (2, 11, 392, 48, 1, 24)] {
        let at = 64 + index * 64;
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        bytes[at + 56..at + 64].copy_from_slice(&width.to_le_bytes());
    }
    bytes[384..387].copy_from_slice(b"\0f\0");
    bytes[416..420].copy_from_slice(&1u32.to_le_bytes());
    bytes[420] = 0x22; // STB_WEAK, STT_FUNC.
    bytes[422..424].copy_from_slice(&0xfff1u16.to_le_bytes());
    bytes
}

#[test]
fn explicit_undefined_strengthens_a_weak_dso_import_but_lld_globs_do_not() {
    let storage = LinkStorage::new();
    let bytes = weak_library();
    let dsos = [SharedObject::parse(&storage, "weak.so".into(), "weak.so", &bytes, true).unwrap()];
    for lld in [false, true] {
        for explicit in [false, true] {
            let mut globals = [Global::undefined(b"f")];
            globals[0].set_strong_ref(Some(StrongReference::Forced));
            let symbols = SymbolPolicy { ld_lld: lld, ..SymbolPolicy::default() };
            classify::<true>(
                &mut globals,
                &[GlobalId::from_usize_unchecked(0)],
                Inputs {
                    script_layout: None,
                    explicit_undefined: &|name| explicit && name == b"f",
                    script_symbols: &[],
                    files: &[],
                    discarded: &[],
                    dsos: &dsos,
                    shared: false,
                    dynamic: true,
                    pic: true,
                    relocatable: false,
                    no_undefined: false,
                    unresolved: Unresolved::ReportAll,
                    undef_action: UndefAction::Fail,
                    symbols,
                    phys_start_stop: false,
                    standard_symbols: true,
                },
            );
            assert!(matches!(globals[0].def, Definition::Dynamic { weak, .. } if weak == (lld && !explicit)));
        }
    }
}
