use bald_dynamic::{DsoRef, DsoRefKind, SharedObject};
use bald_input_parse::parse_object;
use bald_input_scan::retain_summary;
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, MemberUnit, RawInput};
use bald_lto_abi::IrFacts;
use bald_resolve_extract::select_live_raw_pipelined;
use bald_resolve_extract_types::{LtoObjects, Roots};
use bald_test_support_elf_images::object_bytes;

fn library_image() -> [u8; 64] {
    let mut image = [0u8; 64];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    image[16..18].copy_from_slice(&3u16.to_le_bytes());
    image[18..20].copy_from_slice(&62u16.to_le_bytes());
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[52..54].copy_from_slice(&64u16.to_le_bytes());
    image[58..60].copy_from_slice(&64u16.to_le_bytes());
    image
}

#[test]
fn post_codegen_selection_keeps_original_ir_barriers_and_independent_helper_demand() {
    for weak_ir in [false, true] {
        for helper_needed in [false, true] {
            for facts_present in [false, true] {
                for native_strong in [false, true] {
                    let storage = LinkStorage::new();
                    let keys = storage.name_hash().keys();
                    let image = library_image();
                    let mut library =
                        SharedObject::parse(&storage, "plugin.so".into(), "plugin.so", &image, true).unwrap();
                    library.refs.push(DsoRef {
                        symbol_index: 1,
                        name: b"target",
                        kind: DsoRefKind::Strong,
                        versioned: false,
                        variant_cc: false,
                        sym_type: 2,
                    });
                    let before = object_bytes(&[(b"main", false)]);
                    let mut generated_bytes = object_bytes(&[(b"target", true), (b"helper", true)]);
                    if !native_strong {
                        generated_bytes[420] = 0x20;
                    }
                    let generated = parse_object(&storage, "generated.o", &generated_bytes).unwrap();
                    // A removed IR reference need not leave a corresponding native
                    // symbol. Here the remaining native uses are deliberately strong.
                    let main = parse_object(&storage, "main.o", &before).unwrap();
                    let syms = if helper_needed {
                        vec![LazySym::StrongDef(b"target"), LazySym::StrongDef(b"helper")]
                    } else {
                        vec![LazySym::StrongDef(b"target")]
                    };
                    let (syms, meta) = retain_summary(&storage, keys, syms.len(), syms.into_iter());
                    let member_bytes = object_bytes(&[(b"target", false), (b"helper", false)]);
                    let member = MemberUnit {
                        grouped: false.into(),
                        has_deplibs: false,
                        name: "lib.a(member.o)",
                        archive_name_len: 5,
                        rank: 2,
                        read_until: u32::MAX.into(),
                        data: &member_bytes,
                        syms,
                        meta,
                    };
                    let files = [
                        RawInput::Object(main),
                        RawInput::Dso(Box::new(library)),
                        RawInput::Member(&member),
                        RawInput::Object(generated),
                    ];
                    let facts = if weak_ir {
                        IrFacts { definitions: vec![], weak_undefined: vec![b"target".to_vec()], ..Default::default() }
                    } else {
                        IrFacts {
                            definitions: vec![(b"target".to_vec(), 0)],
                            weak_undefined: vec![],
                            ..Default::default()
                        }
                    };
                    let selected = select_live_raw_pipelined(
                        &storage,
                        &files,
                        Roots {
                            ld_lld: true,
                            lto: LtoObjects {
                                ir: facts_present.then_some(&facts),
                                start: 3,
                                count: 1,
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        None,
                        None,
                        None,
                    )
                    .unwrap();
                    // Actual generated strong references remain real demands. A
                    // definition barrier blocks target, while a weak-origin barrier
                    // blocks only the DSO's reference, not this native strong use.
                    assert_eq!(
                        selected.live[2],
                        helper_needed || !facts_present || weak_ir && native_strong,
                        "weak={weak_ir}/helper={helper_needed}/facts={facts_present}/native={native_strong}"
                    );
                }
            }
        }
    }
}
