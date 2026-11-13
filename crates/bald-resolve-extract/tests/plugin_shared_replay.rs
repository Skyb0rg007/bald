mod script_opening_fixture;
use bald_dynamic::SharedObject;
use bald_input_materialize::materialize_raw;
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, LtoUnit, RawInput};
use bald_lto_abi::IrFacts;
use bald_resolve_extract::select_live_pipelined;
use bald_resolve_extract_types::{LtoObjects, Roots};

#[test]
fn relocated_ir_shared_history_still_obeys_archive_order_and_surviving_codegen_demand() {
    for archive in [0, 1, 2] {
        for referenced in [false, true] {
            for settled in [false, true] {
                let storage = LinkStorage::new();
                let generated = usize::from(archive == 0);
                let provider = if archive == 2 { 1 } else { 2 };
                let definition = [LazySym::StrongDef(b"target")];
                let reference = [LazySym::StrongUndef(b"target")];
                let symbols = if referenced { &reference[..] } else { &[] };
                let mut images = [script_opening_fixture::image(symbols), script_opening_fixture::image(&definition)];
                // A function is a real archive provider, but cannot upgrade COMMON storage.
                let symtab =
                    u64::from_le_bytes(images[1][64 + 3 * 64 + 24..64 + 3 * 64 + 32].try_into().unwrap()) as usize;
                images[1][symtab + 24 + 4] = 0x12;
                let units: Vec<_> = images
                    .iter()
                    .enumerate()
                    .map(|(index, data)| {
                        let at = if index == 0 { generated } else { archive };
                        LtoUnit {
                            read_until: if index == 1 && archive > generated { u32::MAX } else { at as u32 * 2 + 2 },
                            has_object_only: false,
                            grouped: false.into(),
                            name: if index == 0 { "generated.o" } else { "lib.a(member.o)" },
                            archive_name_len: if index == 0 { 0 } else { 5 },
                            archive_offset: None,
                            rank: at as u32 * 2 + 2,
                            data,
                            syms: Some(if index == 0 { symbols } else { &definition }),
                            meta: &[],
                            lazy: index != 0,
                        }
                    })
                    .collect();
                let mut shared = script_opening_fixture::image(&definition);
                shared[16..18].copy_from_slice(&3u16.to_le_bytes());
                shared[64 + 3 * 64 + 4..64 + 3 * 64 + 8].copy_from_slice(&11u32.to_le_bytes());
                let mut dso = SharedObject::parse(&storage, "lib.so".into(), "lib.so", &shared, false).unwrap();
                dso.rank = provider as u32 * 2 + 2;
                let mut raw = vec![RawInput::Lto(&units[0]), RawInput::Lto(&units[1])];
                raw.insert(provider, RawInput::Dso(Box::new(dso)));
                if archive == 0 {
                    raw.swap(0, 1);
                }
                let native = materialize_raw(&storage, raw, false).unwrap();
                if archive > generated {
                    let bald_input_types::LoadedFile::Lazy(member) = &native[archive] else {
                        panic!("archive expected")
                    };
                    member.read_until.store(u32::MAX, std::sync::atomic::Ordering::Relaxed);
                }
                let history = IrFacts {
                    shared_definitions: vec![b"target".to_vec()],
                    replayed_shared: if settled { vec![] } else { vec![(b"target".to_vec(), "lib.so".into())] },
                    ..Default::default()
                };
                let references = ["target".into()];
                let roots = Roots {
                    lto: LtoObjects {
                        ir: Some(&history),
                        start: generated,
                        count: 1,
                        references: &references,
                        library_rescan: Some(3),
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let selected = select_live_pipelined(&storage, &native, roots, None, None, None).unwrap();
                assert_eq!(
                    selected.live[archive],
                    referenced && !settled && archive == 1,
                    "archive={archive} generated={generated} provider={provider} referenced={referenced} settled={settled}"
                );
            }
        }
    }
}
