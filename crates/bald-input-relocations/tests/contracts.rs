use bald_elf_abi::{Rela, Shdr};
use bald_elf_types::{
    SHF_ALLOC, SHT_CREL, SHT_LLVM_CALL_GRAPH_PROFILE, SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_SYMTAB,
};
use bald_input_relocations::parse;
use bald_input_storage::LinkStorage;

fn headers(kind: u32, alloc: bool) -> Vec<Shdr> {
    let mut sections: Vec<Shdr> = vec![bytemuck::Zeroable::zeroed(); 4];
    sections[1].sh_type = SHT_PROGBITS;
    sections[1].sh_flags = if alloc { SHF_ALLOC } else { 0 };
    sections[1].sh_size = 8;
    sections[2].sh_type = SHT_SYMTAB;
    sections[3].sh_type = kind;
    sections[3].sh_link = 2;
    sections[3].sh_info = 1;
    sections[3].sh_entsize = size_of::<Rela>() as u64;
    sections
}

fn error(sections: &[Shdr], bytes: &[u8]) -> String {
    parse(
        &LinkStorage::new(),
        "contract.o",
        bytes,
        sections,
        (1, Some(&sections[2])),
        sections
            .iter()
            .filter(|s| matches!(s.sh_type, SHT_REL | SHT_RELA | SHT_CREL))
            .count(),
    )
    .err()
    .expect("invalid table must fail")
    .to_string()
}

#[test]
fn elf64_rel_cannot_be_silently_ignored() {
    let sections = headers(SHT_REL, true);
    assert!(error(&sections, &[]).contains("ELF64 REL relocations are not supported"));
}

#[test]
fn llvm_profile_rel_keeps_its_metadata_reader_and_table_contract() {
    let storage = LinkStorage::new();
    let mut sections = headers(SHT_REL, false);
    sections[1].sh_type = SHT_LLVM_CALL_GRAPH_PROFILE;
    sections[3].sh_entsize = 16;
    let parsed = parse(
        &storage,
        "profile.o",
        &[],
        &sections,
        (1, Some(&sections[2])),
        sections
            .iter()
            .filter(|s| matches!(s.sh_type, SHT_REL | SHT_RELA | SHT_CREL))
            .count(),
    )
    .unwrap();
    assert!(parsed.relas.get(1).is_empty());
    assert_eq!(parsed.alloc_rela_count, 0);
    sections.push(sections[3]);
    assert!(error(&sections, &[]).contains("multiple relocation sections"));
    sections.pop();
    sections[3].sh_link = 0;
    assert!(error(&sections, &[]).contains("does not link"));
    sections[3].sh_link = 2;
    sections[1].sh_flags = SHF_ALLOC;
    assert!(error(&sections, &[]).contains("ELF64 REL relocations are not supported"));
}

#[test]
fn rela_records_must_have_the_declared_stride() {
    for stride in [0, 8, 16, 32, u64::MAX] {
        let mut sections = headers(SHT_RELA, true);
        sections[3].sh_entsize = stride;
        assert!(error(&sections, &[]).contains("invalid RELA entry size"));
    }
}

#[test]
fn every_table_must_name_the_selected_symbol_table() {
    for kind in [SHT_RELA, SHT_CREL] {
        for link in [0, 1, 3, u32::MAX, 4] {
            let mut sections = headers(kind, false);
            sections.push(sections[2]); // A different, well-typed symbol table is insufficient.
            sections[3].sh_link = link;
            assert!(error(&sections, &[8, 0]).contains("does not link"));
        }
    }
}

#[test]
fn duplicate_tables_cannot_overwrite_eager_or_lazy_records() {
    for alloc in [false, true] {
        for first in [SHT_RELA, SHT_CREL] {
            for second in [SHT_RELA, SHT_CREL] {
                let mut sections = headers(first, alloc);
                if first == SHT_CREL {
                    // One relocation with zero deltas. Non-allocated CREL
                    // stays lazy; RELA below is empty but still owns its target.
                    sections[3].sh_size = 2;
                }
                let mut later = sections[3];
                later.sh_type = second;
                sections.push(later);
                assert!(error(&sections, &[8, 0]).contains("multiple relocation sections"));
            }
        }
    }
}

#[test]
fn lazy_crel_cannot_target_null_itself_or_another_relocation_table() {
    for target in [0, 3, 4, u32::MAX] {
        let mut sections = headers(SHT_CREL, false);
        sections[3].sh_size = 2;
        sections[3].sh_info = target;
        sections.push(sections[3]);
        assert!(error(&sections, &[8, 0]).contains("invalid target section"));
    }
}

#[test]
fn ordinary_rela_and_deferred_crel_keep_their_records() {
    for kind in [SHT_RELA, SHT_CREL] {
        for alloc in [false, true] {
            let storage = LinkStorage::new();
            let mut sections = headers(kind, alloc);
            let bytes: &[u8] = if kind == SHT_CREL { &[8, 0] } else { &[0; 24] };
            sections[3].sh_size = bytes.len() as u64;
            let parsed = parse(
                &storage,
                "valid.o",
                bytes,
                &sections,
                (1, Some(&sections[2])),
                sections
                    .iter()
                    .filter(|s| matches!(s.sh_type, SHT_REL | SHT_RELA | SHT_CREL))
                    .count(),
            )
            .unwrap();
            if !alloc && kind == SHT_CREL {
                assert_eq!(parsed.lazy.len(), 1);
                assert_eq!(parsed.lazy[0].decoded(&storage).unwrap().len(), 1);
            } else {
                assert_eq!(parsed.relas.get(1).len(), 1);
            }
            assert_eq!(parsed.alloc_rela_count, usize::from(alloc));
        }
    }
}

#[test]
fn aligned_native_rela_remains_borrowed_without_compact_conversion() {
    let rows = [Rela {
        r_offset: 0,
        r_info: 0,
        r_addend: i64::MIN,
    }];
    let bytes = bytemuck::cast_slice(&rows);
    let mut sections = headers(SHT_RELA, true);
    sections[3].sh_size = bytes.len() as u64;
    let storage = LinkStorage::new();
    let parsed = parse(
        &storage,
        "borrow.o",
        bytes,
        &sections,
        (1, Some(&sections[2])),
        sections
            .iter()
            .filter(|s| matches!(s.sh_type, SHT_REL | SHT_RELA | SHT_CREL))
            .count(),
    )
    .unwrap();
    match *parsed.relas.get(1) {
        bald_reloc_records::Relocations::Full(actual) => {
            assert!(std::ptr::eq(actual.as_ptr(), rows.as_ptr()))
        }
        bald_reloc_records::Relocations::Compact(_) => panic!("native RELA must remain borrowed"),
    }
}

#[test]
fn zero_count_crel_is_validated_eagerly_including_trailing_bytes() {
    for alloc in [false, true] {
        for header in 0..8 {
            let storage = LinkStorage::new();
            let mut sections = headers(SHT_CREL, alloc);
            sections[3].sh_size = 1;
            let data = [header];
            let parsed = parse(
                &storage,
                "empty.o",
                &data,
                &sections,
                (1, Some(&sections[2])),
                sections
                    .iter()
                    .filter(|s| matches!(s.sh_type, SHT_REL | SHT_RELA | SHT_CREL))
                    .count(),
            )
            .unwrap();
            assert!(parsed.lazy.is_empty());
            assert!(parsed.relas.get(1).is_empty());
            sections[3].sh_size = 2;
            assert!(error(&sections, &[header, 0]).contains("invalid CREL relocation table"));
        }
    }
}

#[test]
fn ordering_proof_covers_native_compact_and_unobserved_tables() {
    for machine in [bald_elf_types::EM_RISCV, bald_elf_types::EM_LOONGARCH, 62] {
        for compact in [false, true] {
            for ordered in [false, true] {
                let offsets = if ordered { [0, 4, 4] } else { [4, 0, 4] };
                let rows = offsets.map(|r_offset| Rela {
                    r_offset,
                    r_info: 0,
                    r_addend: 0,
                });
                let mut data = vec![0; 32];
                data[18..20].copy_from_slice(&machine.to_le_bytes());
                if compact {
                    if ordered {
                        data.extend([24, 0, 16, 0]);
                    } else {
                        data.extend([24, 16, 0xf0]);
                        data.extend([0xff; 8]);
                        data.extend([7, 16]);
                    }
                } else {
                    data.extend_from_slice(bytemuck::cast_slice(&rows));
                }
                let mut sections = headers(if compact { SHT_CREL } else { SHT_RELA }, true);
                sections[3].sh_offset = 32;
                sections[3].sh_size = (data.len() - 32) as u64;
                let storage = LinkStorage::new();
                let parsed = parse(
                    &storage,
                    "ordered.o",
                    &data,
                    &sections,
                    (1, Some(&sections[2])),
                    1,
                )
                .unwrap();
                assert_eq!(parsed.allocated_ordered, ordered && machine != 62);
                assert_eq!(
                    parsed
                        .relas
                        .get(1)
                        .iter()
                        .map(|r| r.r_offset)
                        .collect::<Vec<_>>(),
                    offsets
                );
            }
        }
    }
}

#[test]
fn later_ordered_tables_cannot_erase_an_unordered_table() {
    for reverse in [false, true] {
        let ordered = [
            Rela {
                r_offset: 0,
                r_info: 0,
                r_addend: 0,
            },
            Rela {
                r_offset: 4,
                r_info: 0,
                r_addend: 0,
            },
        ];
        let unordered = [ordered[1], ordered[0]];
        let mut data = vec![0; 32];
        data[18..20].copy_from_slice(&bald_elf_types::EM_RISCV.to_le_bytes());
        for rows in if reverse {
            [&ordered, &unordered]
        } else {
            [&unordered, &ordered]
        } {
            data.extend_from_slice(bytemuck::cast_slice(rows));
        }
        let mut sections = headers(SHT_RELA, true);
        sections[3].sh_offset = 32;
        sections[3].sh_size = 48;
        sections.push(sections[1]);
        sections.push(sections[3]);
        sections[5].sh_info = 4;
        sections[5].sh_offset = 80;
        let storage = LinkStorage::new();
        let parsed = parse(
            &storage,
            "mixed.o",
            &data,
            &sections,
            (1, Some(&sections[2])),
            2,
        )
        .unwrap();
        assert!(!parsed.allocated_ordered);
    }
}

#[test]
fn unallocated_ungrouped_note_relocations_have_gc_capacity_in_both_encodings() {
    for kind in [SHT_RELA, SHT_CREL] {
        for grouped in [false, true] {
            let storage = LinkStorage::new();
            let mut sections = headers(kind, false);
            sections[1].sh_type = bald_elf_types::SHT_NOTE;
            sections[1].sh_flags = if grouped {
                bald_elf_types::SHF_GROUP
            } else {
                0
            };
            let bytes: &[u8] = if kind == SHT_CREL { &[8, 0] } else { &[0; 24] };
            sections[3].sh_size = bytes.len() as u64;
            let parsed = parse(
                &storage,
                "note.o",
                bytes,
                &sections,
                (1, Some(&sections[2])),
                1,
            )
            .unwrap();
            assert_eq!(parsed.alloc_rela_count, usize::from(!grouped));
        }
    }
}

#[test]
fn lld_rela_uses_fixed_records_and_the_selected_symtab() {
    for link in [0, 1, 2, 99] {
        for stride in [0, 24, 32] {
            let storage = LinkStorage::new();
            let mut sections = headers(SHT_RELA, true);
            sections[3].sh_link = link;
            sections[3].sh_entsize = stride;
            sections[3].sh_size = 24;
            let bytes = [0u8; 24];
            let parsed = bald_input_relocations::parse_with_mode(
                &storage,
                "lld.o",
                &bytes,
                &sections,
                (1, Some(&sections[2])),
                1,
                true,
            )
            .unwrap();
            assert_eq!(parsed.relas.get(1).len(), 1);
            sections[3].sh_size = 23;
            assert!(
                bald_input_relocations::parse_with_mode(
                    &storage,
                    "lld.o",
                    &bytes,
                    &sections,
                    (1, Some(&sections[2])),
                    1,
                    true,
                )
                .is_err()
            );
        }
    }
}
