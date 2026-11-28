use bald_args_elf::{SymbolPolicy, UndefAction, Unresolved};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use bald_input_types::GlobalId;
use bald_resolve_bind_undefined::{Inputs, classify};
use bald_resolve_types::{Definition, Global, StrongReference};

fn weak_library() -> Vec<u8> {
    let mut bytes = vec![0u8; 440];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 3u16), (18, 62), (52, 64), (58, 64), (60, 3)] {
        Le::put_at::<u16>(&mut bytes, at, value);
    }
    Le::put_at(&mut bytes, 20, 1u32);
    Le::put_at(&mut bytes, 40, 64u64);
    for (index, kind, offset, size, link, width) in [(1, 3u32, 384u64, 3u64, 0u32, 0u64), (2, 11, 392, 48, 1, 24)] {
        let at = 64 + index * 64;
        Le::put_at::<u32>(&mut bytes, at + 4, kind);
        Le::put_at::<u64>(&mut bytes, at + 24, offset);
        Le::put_at::<u64>(&mut bytes, at + 32, size);
        Le::put_at::<u32>(&mut bytes, at + 40, link);
        Le::put_at::<u64>(&mut bytes, at + 56, width);
    }
    bytes[384..387].copy_from_slice(b"\0f\0");
    Le::put_at(&mut bytes, 416, 1u32);
    bytes[420] = 0x22; // STB_WEAK, STT_FUNC.
    Le::put_at::<u16>(&mut bytes, 422, 0xfff1u16);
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
