use bald_binary_read::endian::{ByteOrder, Le};
use bald_dynamic::SharedObject;
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS, STT_OBJECT};
use bald_input_storage::LinkStorage;
use bald_input_types::{DsoId, DynamicSymbolId, GlobalId};
use bald_layout_script_types::OutSecs;
use bald_layout_types::{CopyAlias, CopyRelocation, CopyRelocationId, DynStringOffset};
use bald_resolve_types::{Definition, DynamicSource, Global, IR_COMMON_PROVIDER};
use bald_test_support_resolution::empty_resolution;
use rustc_hash::{FxHashMap, FxHashSet};
#[test]
fn ir_common_copy_export_binding_preserves_alias_geometry() {
    let storage = LinkStorage::new();
    let data = provider();
    let dsos = [SharedObject::parse(&storage, "provider.so".into(), "provider.so", &data, false).unwrap()];
    let mut count = 0;
    for lld in [false, true] {
        for marked in [false, true] {
            for displaced in [false, true] {
                for order in [&[0usize][..], &[0, 2], &[2, 0], &[0, 1], &[1, 0], &[0, 1, 2]] {
                    for alias in [false, true] {
                        if alias && order.contains(&1) {
                            continue;
                        }
                        let names: [&[u8]; 3] = [b"q", b"a", b"w"];
                        let globals = names
                            .iter()
                            .map(|name| {
                                let mut global = Global::undefined(name);
                                global.def = Definition::Dynamic {
                                    source: DynamicSource::provider(DsoId::from_u32(0)),
                                    sym_type: STT_OBJECT,
                                    size: 8,
                                    weak: false,
                                };
                                global.undef_type = 0;
                                global
                            })
                            .collect();
                        let mut resolution = empty_resolution(storage.name_hash().keys(), globals);

                        let mut old_copies = order
                            .iter()
                            .map(|&index| CopyRelocation {
                                global: GlobalId::from_usize_unchecked(index),
                                address: 0,
                                duplicate: false,
                                readonly: false,
                                weak: false,
                            })
                            .collect::<Vec<_>>();
                        let mut new_copies = old_copies.clone();
                        let mut old_aliases = if alias {
                            vec![CopyAlias {
                                name: DynStringOffset::from_usize_unchecked(0),
                                copy: CopyRelocationId::from_usize_unchecked(0),
                                index: DynamicSymbolId::from_usize_unchecked(1),
                                sym_type: STT_OBJECT,
                                weak: false,
                                copy_record: false,
                                size: 8,
                            }]
                        } else {
                            vec![]
                        };
                        let mut new_aliases = old_aliases.clone();
                        let mut old_sections = OutSecs::default();
                        let bss = old_sections.get_sec(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
                        old_sections.secs[bss].size = 3;
                        let mut new_sections = old_sections.clone();
                        let effective = FxHashMap::default();
                        let displaced = if displaced {
                            [GlobalId::from_usize_unchecked(0)].into_iter().collect()
                        } else {
                            FxHashSet::default()
                        };
                        bald_layout_dyn_copies::allocate(
                            (&mut old_copies, &mut old_aliases),
                            &displaced,
                            &dsos,
                            &resolution,
                            &mut old_sections,
                            &effective,
                            (lld, true),
                        )
                        .unwrap();
                        resolution.globals[0].undef_type = if marked { IR_COMMON_PROVIDER } else { 0 };
                        bald_layout_dyn_copies::allocate(
                            (&mut new_copies, &mut new_aliases),
                            &displaced,
                            &dsos,
                            &resolution,
                            &mut new_sections,
                            &effective,
                            (lld, true),
                        )
                        .unwrap();
                        assert_eq!(new_aliases, old_aliases);
                        assert_eq!(new_sections.by_name, old_sections.by_name);
                        assert_eq!(new_sections.secs.len(), old_sections.secs.len());
                        for (a, b) in new_sections.secs.iter().zip(&old_sections.secs) {
                            assert_eq!((a.size, a.align, a.flags, a.sh_type), (b.size, b.align, b.flags, b.sh_type));
                        }
                        for (a, b) in new_copies.iter().zip(&old_copies) {
                            assert_eq!(
                                (a.global, a.address, a.duplicate, a.readonly),
                                (b.global, b.address, b.duplicate, b.readonly)
                            );
                            assert_eq!(a.weak, if !lld && marked && a.global.index() == 0 { false } else { b.weak });
                        }
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 72);
}

// Three real ELF64 dynamic definitions share initialized storage: q/w are
// weak and a is strong. No compiler or platform loader is needed for this API test.
fn provider() -> Vec<u8> {
    let mut bytes = vec![0u8; 432];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 3u16), (18, 62), (52, 64), (58, 64), (60, 4)] {
        Le::put_at::<u16>(&mut bytes, at, value);
    }
    Le::put_at(&mut bytes, 20, 1u32);
    Le::put_at(&mut bytes, 40, 64u64);
    for (index, kind, flags, offset, size, link, alignment, width) in
        [(1, 3u32, 0u64, 320u64, 7u64, 0u32, 1u64, 0u64), (2, 11, 2, 328, 96, 1, 8, 24), (3, 1, 3, 424, 8, 0, 8, 0)]
    {
        let at = 64 + index * 64;
        Le::put_at::<u32>(&mut bytes, at + 4, kind);
        Le::put_at::<u64>(&mut bytes, at + 8, flags);
        Le::put_at::<u64>(&mut bytes, at + 24, offset);
        Le::put_at::<u64>(&mut bytes, at + 32, size);
        Le::put_at::<u32>(&mut bytes, at + 40, link);
        Le::put_at::<u64>(&mut bytes, at + 48, alignment);
        Le::put_at::<u64>(&mut bytes, at + 56, width);
    }
    Le::put_at::<u64>(&mut bytes, 64 + 3 * 64 + 16, 0x1000u64);
    bytes[320..327].copy_from_slice(b"\0q\0a\0w\0");
    for (index, name, binding) in [(1, 1u32, 2u8), (2, 3, 1), (3, 5, 2)] {
        let at = 328 + index * 24;
        Le::put_at::<u32>(&mut bytes, at, name);
        bytes[at + 4] = binding << 4 | 1;
        Le::put_at(&mut bytes, at + 6, 3u16);
        Le::put_at::<u64>(&mut bytes, at + 8, 0x1000u64);
        Le::put_at(&mut bytes, at + 16, 8u64);
    }
    Le::put_at(&mut bytes, 424, 12u64);
    bytes
}
