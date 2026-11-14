mod reference;
use bald_coff::CoffObject;
use bald_pe_section_plan::Discovered;
use bald_pe_section_plan::SectionPlan;
use bald_pe_write_plan::{OutSec, Placement};
use bald_pe_write_types::{InputSectionRef, OutputSectionId};

#[test]
fn gnu_import_tables_observe_target_words_without_changing_msvc_alignment() {
    for machine in [0x14cu16, 0x8664, 0xaa64] {
        let word = if machine == 0x14c { 4 } else { 8 };
        for null in [false, true] {
            for declared in [4u64, 8, 32] {
                let mut sections = vec![(b".idata$2", 40u32, 4)];
                if null {
                    sections.push((b".idata$3", 20, 4));
                }
                sections.extend([(b".idata$4", 2 * word, declared), (b".idata$5", 2 * word, declared)]);
                let mut bytes = vec![0u8; 20 + 40 * sections.len()];
                bytes[..2].copy_from_slice(&machine.to_le_bytes());
                bytes[2..4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
                for (i, (name, size, align)) in sections.iter().enumerate() {
                    let at = 20 + 40 * i;
                    let offset = bytes.len() as u32;
                    bytes[at..at + 8].copy_from_slice(*name);
                    bytes[at + 16..at + 20].copy_from_slice(&size.to_le_bytes());
                    bytes[at + 20..at + 24].copy_from_slice(&offset.to_le_bytes());
                    let chars = 0xc0000040u32 | (align.trailing_zeros() + 1) << 20;
                    bytes[at + 36..at + 40].copy_from_slice(&chars.to_le_bytes());
                    bytes.resize(bytes.len() + *size as usize, 0);
                }
                let objects = [CoffObject::parse("native-tables", &bytes).unwrap()];
                let out = OutputSectionId::from_usize_unchecked(0);
                for defaults in [bald_pe_section_plan::DefaultMerges::None, bald_pe_section_plan::DefaultMerges::Msvc] {
                    let discovered = Discovered {
                        outsecs: vec![OutSec {
                            name: b".idata".to_vec(),
                            chars: 0xc0000040,
                            align: declared,
                            size: 0,
                            rva: 0,
                            file_off: 0,
                            has_raw: true,
                            initialized_size: None,
                        }],
                        out_index: [(b".idata".as_slice(), out)].into_iter().collect(),
                        placements: vec![vec![Placement { out, ..Default::default() }; sections.len()]],
                        contributions: (0..sections.len())
                            .map(|i| (InputSectionRef::from_indices_unchecked(0, i), out, 0))
                            .collect(),
                    };
                    let plan = bald_pe_section_placement::place(
                        &objects,
                        discovered,
                        Vec::new(),
                        Default::default(),
                        false,
                        defaults,
                        None,
                    )
                    .unwrap();
                    let table = if null { 2 } else { 1 };
                    let gnu = defaults == bald_pe_section_plan::DefaultMerges::None;
                    let required = if gnu { declared.max(u64::from(word)) } else { declared };
                    for index in [table, table + 1] {
                        assert_eq!(plan.placements[0][index].off % required, 0);
                    }
                    assert_eq!(plan.traditional_import.unwrap().dir_size, 60);
                    if declared == 4 {
                        assert_eq!(plan.placements[0][table].off, if gnu && word == 8 { 64 } else { 60 });
                    }
                }
            }
        }
    }
    let empty = Discovered {
        outsecs: Vec::new(),
        out_index: Default::default(),
        placements: Vec::new(),
        contributions: Vec::new(),
    };
    let plan = bald_pe_section_placement::place(
        &[],
        empty,
        Vec::new(),
        Default::default(),
        false,
        bald_pe_section_plan::DefaultMerges::None,
        None,
    )
    .unwrap();
    assert!(plan.traditional_import.is_none());
    assert!(plan.outsecs.is_empty());
}

fn object_bytes(directives: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 20 + 40 * 32];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&32u16.to_le_bytes());
    bytes[20..28].copy_from_slice(b".drectve");
    bytes[36..40].copy_from_slice(&(directives.len() as u32).to_le_bytes());
    let offset = bytes.len() as u32;
    bytes[40..44].copy_from_slice(&offset.to_le_bytes());
    bytes[56..60].copy_from_slice(&0x100a00u32.to_le_bytes());
    bytes.extend_from_slice(directives);
    bytes
}
fn fixture(count: usize, sources: usize) -> Discovered<'static> {
    let mut outsecs = Vec::new();
    let mut out_index: rustc_hash::FxHashMap<&'static [u8], OutputSectionId> = Default::default();
    for name in [b"a".as_slice(), b"b", b"c", b"d", b"e", b"f", b"g", b"h", b"target", b"unmoved"] {
        let id = OutputSectionId::from_usize_unchecked(outsecs.len());
        outsecs.push(OutSec {
            name: name.to_vec(),
            chars: 0x40000040,
            align: 16,
            size: 64,
            rva: 0,
            file_off: 0,
            has_raw: true,
            initialized_size: None,
        });
        out_index.insert(name, id);
    }
    let placements = (0..count.div_ceil(32))
        .map(|row| {
            (0..32.min(count - row * 32))
                .map(|i| Placement {
                    out: OutputSectionId::from_usize_unchecked(if sources == 0 {
                        9
                    } else {
                        (row * 32 + i) % (sources + 2)
                    }),
                    off: (i % 4) as u64,
                    dropped: i % 7 == 0,
                    ..Default::default()
                })
                .collect()
        })
        .collect();
    Discovered { outsecs, out_index, placements, contributions: Vec::new() }
}

fn check(count: usize, directives: &[u8], size: u64, overflow: bool, alias: bool) {
    let bytes = object_bytes(directives);
    let objects = [CoffObject::parse("oracle", &bytes).unwrap()];
    let make = || {
        let mut d = fixture(count, 8);
        d.outsecs[0].size = size;
        d.out_index.insert(b".bss", OutputSectionId::from_usize_unchecked(7));
        for (i, section) in d.outsecs.iter_mut().enumerate() {
            section.align = 1 << (i % 6);
            section.chars = if i % 2 == 0 { 0x40000040 } else { 0x60000020 };
            section.has_raw = i % 3 != 0;
        }
        if overflow && count > 0 {
            d.placements[0][0].off = u64::MAX;
            d.placements[0][0].dropped = false;
        }
        if alias {
            d.out_index.insert(b"b", OutputSectionId::from_usize_unchecked(0));
        }
        d
    };
    let d = make();
    let mut expected = SectionPlan {
        script_outputs: Vec::new(),
        contribution_order: Vec::new(),
        comdats: Vec::new(),
        outsecs: d.outsecs,
        out_index: d.out_index,
        placements: d.placements,
        traditional_import: None,
        warnings: Vec::new(),
        deferred_merges: Vec::new(),
    };
    let b = reference::apply(&objects, &mut expected);
    let a = bald_pe_section_placement::place(
        &objects,
        make(),
        Vec::new(),
        Default::default(),
        false,
        bald_pe_section_plan::DefaultMerges::None,
        None,
    );
    assert_eq!(a.is_ok(), b.is_ok(), "{directives:?}");
    if let Ok(a) = a {
        assert_eq!(a.warnings, expected.warnings);
        assert_eq!(a.deferred_merges, expected.deferred_merges);
        assert_eq!(a.out_index, expected.out_index);
        assert_eq!(a.outsecs.len(), expected.outsecs.len());
        for (a, b) in a.outsecs.iter().zip(&expected.outsecs) {
            assert_eq!((&a.name, a.size, a.align, a.chars, a.has_raw), (&b.name, b.size, b.align, b.chars, b.has_raw));
        }
        for (a, b) in a.placements.iter().flatten().zip(expected.placements.iter().flatten()) {
            assert_eq!((a.out, a.off, a.dropped), (b.out, b.off, b.dropped));
        }
    }
}
#[test]
fn batch_boundaries_and_errors_match_original() {
    for count in [0, 32, 4095, 4096, 4097, 65536] {
        for sources in [0, 1, 2, 3, 4, 8] {
            let directives =
                (0..sources).map(|i| format!(" /merge:{}=target", char::from(b'a' + i))).collect::<String>();
            for size in [0, 17, 64, u64::MAX] {
                check(count, directives.as_bytes(), size, false, false);
            }
            check(count, directives.as_bytes(), 64, true, false);
            check(count, directives.as_bytes(), 64, false, true);
        }
    }
}
#[test]
fn generated_chains_conflicts_cycles_and_missing_sources() {
    let mut seed = 1943u64;
    let names = ["a", "b", "c", "d", "e", "f", "g", "h", "target", "missing", ".bss", ".pdata"];
    for _ in 0..256 {
        let mut directives = String::new();
        for _ in 0..8 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            directives.push_str(&format!(
                " /merge:{}={}",
                names[(seed >> 32) as usize % names.len()],
                names[(seed >> 40) as usize % names.len()]
            ));
        }
        check(4096, directives.as_bytes(), 17, false, false);
    }
}

#[test]
fn msvc_defaults_follow_user_chains_without_overriding_explicit_sources() {
    let bytes = object_bytes(b"/merge:.rdata=CONST /merge:.idata=USER");
    let objects = [CoffObject::parse("<command line>", &bytes).unwrap()];
    let make = || Discovered {
        outsecs: Vec::new(),
        out_index: Default::default(),
        placements: vec![Vec::new()],
        contributions: Vec::new(),
    };
    let plan = bald_pe_section_placement::place(
        &objects,
        make(),
        Vec::new(),
        Default::default(),
        false,
        bald_pe_section_plan::DefaultMerges::Msvc,
        None,
    )
    .unwrap();
    assert!(plan.deferred_merges.contains(&(b".idata".as_slice(), b"USER".as_slice())));
    assert!(plan.deferred_merges.contains(&(b".didat".as_slice(), b"CONST".as_slice())));
    for from in [b".xdata".as_slice(), b".00cfg"] {
        assert!(plan.deferred_merges.contains(&(from, b"CONST".as_slice())));
    }
    assert!(!plan.deferred_merges.iter().any(|(from, _)| *from == b".bss"));
    let destination = &plan.outsecs[plan.out_index[b"CONST".as_slice()].index()];
    assert_eq!(destination.chars, 0x40000040);
    let gnu = bald_pe_section_placement::place(
        &objects,
        make(),
        Vec::new(),
        Default::default(),
        false,
        bald_pe_section_plan::DefaultMerges::None,
        None,
    )
    .unwrap();
    assert!(!gnu.deferred_merges.iter().any(|(from, _)| *from == b".didat"));
}

#[test]
fn lld_mingw_adds_constructor_merges_and_preserves_user_priority() {
    let bytes = object_bytes(b"/merge:.CRT=USER /merge:.rdata=CONST");
    let objects = [CoffObject::parse("<command line>", &bytes).unwrap()];
    let plan = bald_pe_section_placement::place(
        &objects,
        Discovered {
            outsecs: Vec::new(),
            out_index: Default::default(),
            placements: vec![Vec::new()],
            contributions: Vec::new(),
        },
        Vec::new(),
        Default::default(),
        false,
        bald_pe_section_plan::DefaultMerges::MinGw,
        None,
    )
    .unwrap();
    for from in [b".idata".as_slice(), b".didat", b".edata", b".ctors", b".dtors"] {
        assert!(plan.deferred_merges.contains(&(from, b"CONST".as_slice())), "missing merge for {from:?}");
    }
    for (from, to) in [(b".CRT".as_slice(), b"USER".as_slice()), (b".xdata", b"CONST"), (b".00cfg", b"CONST")] {
        assert!(plan.deferred_merges.contains(&(from, to)));
    }
    assert!(!plan.deferred_merges.iter().any(|(from, _)| *from == b".bss"));
}

#[test]
fn lld_defaults_precede_native_object_directives() {
    let bytes = object_bytes(b"/merge:.CRT=USER /merge:.idata=USER /merge:.rdata=CONST");
    let objects = [CoffObject::parse("native-directives.obj", &bytes).unwrap()];
    let plan = bald_pe_section_placement::place(
        &objects,
        Discovered {
            outsecs: Vec::new(),
            out_index: Default::default(),
            placements: vec![Vec::new()],
            contributions: Vec::new(),
        },
        Vec::new(),
        Default::default(),
        false,
        bald_pe_section_plan::DefaultMerges::MinGw,
        None,
    )
    .unwrap();
    assert!(plan.deferred_merges.contains(&(b".idata".as_slice(), b"CONST".as_slice())));
    assert_eq!(plan.warnings.len(), 2);
    assert!(plan.warnings.iter().all(|warning| warning.ends_with("already merged into .rdata")));
}

#[test]
fn default_ordinary_aliases_wait_for_directory_reservations() {
    let bytes = object_bytes(b"");
    let objects = [CoffObject::parse("ordinary.obj", &bytes).unwrap()];
    let names: [&[u8]; 5] = [b".bss", b".xdata", b".CRT", b".data", b".rdata"];
    let outsecs = names
        .iter()
        .enumerate()
        .map(|(i, name)| OutSec {
            name: name.to_vec(),
            chars: if i == 0 || i == 3 { 0xc0000040 } else { 0x40000040 },
            align: 8,
            size: 16,
            rva: 0,
            file_off: 0,
            has_raw: i != 0,
            initialized_size: None,
        })
        .collect();
    let out_index =
        names.iter().enumerate().map(|(i, &name)| (name, OutputSectionId::from_usize_unchecked(i))).collect();
    let plan = bald_pe_section_placement::place(
        &objects,
        Discovered {
            outsecs,
            out_index,
            placements: vec![
                (0..5)
                    .map(|i| Placement { out: OutputSectionId::from_usize_unchecked(i), ..Default::default() })
                    .collect(),
            ],
            contributions: Vec::new(),
        },
        Vec::new(),
        Default::default(),
        false,
        bald_pe_section_plan::DefaultMerges::MinGw,
        None,
    )
    .unwrap();
    // Zero storage follows individual native chunks; readonly aliases follow
    // generated debug/directory chunks, as observed with lld-link 23.
    assert_eq!(plan.out_index[b".bss".as_slice()], plan.out_index[b".data".as_slice()]);
    assert!(!plan.deferred_merges.iter().any(|(from, _)| *from == b".bss"));
    for source in [b".xdata".as_slice(), b".CRT"] {
        assert_ne!(plan.out_index[source], plan.out_index[b".rdata".as_slice()]);
        assert!(plan.deferred_merges.contains(&(source, b".rdata".as_slice())));
        assert_eq!(plan.outsecs[plan.out_index[source].index()].size, 16);
    }
    assert_eq!(plan.outsecs[plan.out_index[b".rdata".as_slice()].index()].size, 16);
    assert_eq!(plan.placements[0][0].out, plan.out_index[b".data".as_slice()]);
    assert_eq!(plan.placements[0][1].out, plan.out_index[b".xdata".as_slice()]);
    assert_eq!(plan.placements[0][2].out, plan.out_index[b".CRT".as_slice()]);
    assert!(plan.deferred_merges.contains(&(b".idata".as_slice(), b".rdata".as_slice())));
}

#[test]
fn early_bss_merges_keep_initialized_input_extent_and_virtual_tail() {
    for bss_size in [0u32, 64] {
        let mut bytes = vec![0u8; 100 + 32768];
        bytes[..2].copy_from_slice(&0xaa64u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
        for (i, (name, size, pointer, chars)) in
            [(b".data".as_slice(), 32768u32, 100u32, 0xc0300040u32), (b".bss".as_slice(), bss_size, 0, 0xc0300080)]
                .into_iter()
                .enumerate()
        {
            let at = 20 + 40 * i;
            bytes[at..at + name.len()].copy_from_slice(name);
            bytes[at + 16..at + 20].copy_from_slice(&size.to_le_bytes());
            bytes[at + 20..at + 24].copy_from_slice(&pointer.to_le_bytes());
            bytes[at + 36..at + 40].copy_from_slice(&chars.to_le_bytes());
        }
        let objects = [CoffObject::parse("ordinary-data", &bytes).unwrap()];
        let mut outsecs = Vec::new();
        let mut out_index = rustc_hash::FxHashMap::default();
        let mut placements = Vec::new();
        let mut contributions = Vec::new();
        for (i, name) in [b".data".as_slice(), b".bss"].into_iter().enumerate() {
            let id = OutputSectionId::from_usize_unchecked(i);
            outsecs.push(OutSec {
                name: name.to_vec(),
                chars: objects[0].sections[i].characteristics & 0xfe0000e0,
                align: 4,
                size: 0,
                rva: 0,
                file_off: 0,
                has_raw: false,
                initialized_size: None,
            });
            out_index.insert(name, id);
            placements.push(Placement { out: id, ..Default::default() });
            contributions.push((InputSectionRef::from_indices_unchecked(0, i), id, 0));
        }
        let plan = bald_pe_section_placement::place(
            &objects,
            Discovered { outsecs, out_index, placements: vec![placements], contributions },
            Vec::new(),
            Default::default(),
            false,
            bald_pe_section_plan::DefaultMerges::Msvc,
            None,
        )
        .unwrap();
        let data = &plan.outsecs[plan.out_index[b".data".as_slice()].index()];
        assert_eq!(data.size, 32768 + u64::from(bss_size));
        assert_eq!(data.raw_size(), 32768);
    }
}
