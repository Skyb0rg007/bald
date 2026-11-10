use bald_pe_coff_symtab::{Inputs, append};
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::{Def, OutSec};
use bald_pe_write_types::{OutputSectionId, RangeThunk, RelocationSite};
use bstr::BString;
use rustc_hash::{FxHashMap, FxHashSet};

#[test]
fn public_symtab_preserves_distinct_thunk_addresses_and_symbol_policy() {
    let text = OutputSectionId::from_usize_unchecked(0);
    let data = OutputSectionId::from_usize_unchecked(1);
    let definitions: NameMap<'_, Def> = NameMap::from_groups(&[], |_, _| {});
    let outsecs: Vec<_> = [b".text".as_slice(), b".idata"]
        .iter()
        .enumerate()
        .map(|(i, name)| OutSec {
            name: name.to_vec(),
            chars: 0x60000020,
            align: 16,
            size: 0x100,
            rva: 0x1000 + i as u64 * 0x1000,
            file_off: 0x200,
            has_raw: true,
            initialized_size: None,
        })
        .collect();
    let mut range_thunks = FxHashMap::default();
    for (i, off, writes) in [(0, 0x20, true), (1, 0x20, false), (2, 0x40, true)] {
        range_thunks.insert(RelocationSite::from_indices_unchecked(0, 0, i), RangeThunk::new(text, off, 0, writes));
    }
    for symbols in [false, true] {
        for referenced_only in [false, true] {
            for discard_locals in [false, true] {
                for included_section in [false, true] {
                    for paired_imports in [false, true] {
                        for retain in [
                            None,
                            Some(vec![]),
                            Some(vec![b"range_extension_thunk".to_vec()]),
                            Some(vec![b"other".to_vec()]),
                        ] {
                            let slots: FxHashMap<BString, u64> = if paired_imports {
                                [(BString::from("import"), 0x2000)].into_iter().collect()
                            } else {
                                FxHashMap::default()
                            };
                            let thunks: FxHashMap<BString, u64> = if paired_imports {
                                [(BString::from("import"), 0x1060)].into_iter().collect()
                            } else {
                                FxHashMap::default()
                            };
                            let expected = symbols
                                && included_section
                                && retain.as_ref().is_none_or(|r| r.iter().any(|n| n == b"range_extension_thunk"));
                            let inputs = Inputs {
                                objects: &[],
                                placements: &[],
                                outsecs: &outsecs,
                                order: &[text, data],
                                section_numbers: &[u16::from(included_section), 2],
                                local_rvas: &[],
                                definitions: &definitions,
                                alias_publics: &[],
                                absolutes: &FxHashMap::default(),
                                unresolved: &FxHashSet::default(),
                                import_slots: &slots,
                                import_thunks: &thunks,
                                range_thunks: &range_thunks,
                                symbols,
                                tail_merge_strings: false,
                                referenced_only,
                                discardable_long_names: false,
                                warn_long_names: false,
                                short_names: Some(false),
                                discard_locals,
                                retain: retain.as_deref(),
                            };
                            let mut image = vec![0; 0x204];
                            image[60..64].copy_from_slice(&0x80u32.to_le_bytes());
                            append(&mut image, &inputs, &mut Vec::new());
                            let read32 = |at| u32::from_le_bytes(image[at..at + 4].try_into().unwrap()) as usize;
                            let (start, count) = (read32(0x8c), read32(0x90));
                            let strings = start + count * 18;
                            let mut found = Vec::new();
                            for at in (start..strings).step_by(18) {
                                let name = if read32(at) == 0 {
                                    let p = strings + read32(at + 4);
                                    let end = image[p..].iter().position(|&b| b == 0).unwrap();
                                    &image[p..p + end]
                                } else {
                                    let end = image[at..at + 8].iter().position(|&b| b == 0).unwrap_or(8);
                                    &image[at..at + end]
                                };
                                if name == b"range_extension_thunk" {
                                    found.push((
                                        read32(at + 8),
                                        i16::from_le_bytes(image[at + 12..at + 14].try_into().unwrap()),
                                        u16::from_le_bytes(image[at + 14..at + 16].try_into().unwrap()),
                                        image[at + 16],
                                    ));
                                }
                            }
                            assert_eq!(
                                found,
                                if expected { vec![(0x20, 1, 0x20, 2), (0x40, 1, 0x20, 2)] } else { vec![] }
                            );
                        }
                    }
                }
            }
        }
    }
}
