use bald_pe_write_plan::{OutSec, Placement};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;

fn native_idata_object() -> Vec<u8> {
    let mut data = vec![0; 20 + 4 * 40];
    data[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    data[2..4].copy_from_slice(&4u16.to_le_bytes());
    for (i, (name, size, chars)) in [
        (b".idata$2", 20u32, 0xc0300040u32),
        (b".idata$4", 16, 0xc0600040),
        (b".idata$5", 16, 0xc0600040),
        (b".idata$7", 8, 0xc0100040),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 20 + i * 40;
        let offset = data.len() as u32;
        data[at..at + 8].copy_from_slice(name);
        data[at + 16..at + 20].copy_from_slice(&size.to_le_bytes());
        data[at + 20..at + 24].copy_from_slice(&offset.to_le_bytes());
        data[at + 36..at + 40].copy_from_slice(&chars.to_le_bytes());
        data.resize(data.len() + size as usize, 0);
        if i == 1 || i == 2 {
            data[offset as usize..offset as usize + 8].copy_from_slice(&0x8000000000000001u64.to_le_bytes());
        }
    }
    data
}

#[test]
fn native_merge_preserves_traditional_directory_coordinates_and_reserved_null() {
    let bytes = native_idata_object();
    let objects = [bald_coff::CoffObject::parse("native-idata", &bytes).unwrap()];
    let source = OutputSectionId::from_usize_unchecked(0);
    let target = OutputSectionId::from_usize_unchecked(2);
    for reserved in [false, true] {
        let mut p = fixture(0, "none");
        p.outsecs[0].name = b".idata".to_vec();
        p.outsecs[0].align = 32;
        p.outsecs[0].size = 120;
        p.outsecs[2].size = 88;
        p.outsecs[2].align = 8;
        p.out_index.insert(b".idata", source);
        p.deferred_merges = vec![(b".idata", b".rdata")];
        p.placements = vec![[0, 64, 96, 112].map(|off| Placement { out: source, off, ..Default::default() }).to_vec()];
        p.traditional_import = reserved.then_some(bald_pe_write_plan::TraditionalImportPlan {
            out: source,
            dir_off: 0,
            dir_size: 40,
            iat_off: 96,
            iat_size: 16,
        });
        bald_pe_directory_merge::apply_objects(&mut p, &[], &objects, 32).unwrap();
        if !reserved {
            // Plain native chunks still use their individual alignments.
            assert_eq!(p.merged[0].unwrap().offset, 0);
            assert_eq!(p.placements[0][0].off, 88);
            assert_eq!(p.placements[0][1].off, 128);
            continue;
        }
        assert_eq!(p.merged[0].unwrap().offset, 96);
        for (place, old) in p.placements[0].iter().zip([0, 64, 96, 112]) {
            assert_eq!((place.out, place.off), (target, old + 96));
        }
        p.outsecs[2].rva = 0x2000;
        bald_pe_directory_merge::place_virtual(&mut p).unwrap();
        let import = p.traditional_import.unwrap();
        assert_eq!(p.outsecs[0].rva + import.dir_off, 0x2060);
        assert_eq!(p.outsecs[0].rva + import.iat_off, 0x20c0);
        assert_eq!(import.dir_size, 40);
        let mut image = vec![0u8; p.outsecs[2].size as usize];
        for (section, place) in objects[0].sections.iter().zip(&p.placements[0]) {
            let data = objects[0].section_data(section);
            image[place.off as usize..place.off as usize + data.len()].copy_from_slice(data);
        }
        assert_eq!(&image[116..136], &[0; 20]);
        for at in [160, 192] {
            assert_eq!(&image[at..at + 8], &0x8000000000000001u64.to_le_bytes());
            assert_eq!(&image[at + 8..at + 16], &[0; 8]);
        }
    }
}

fn fixture(count: usize, shape: &str) -> Prepared<'static> {
    let mut p = Prepared {
        script_outputs: Vec::new(),
        deferred_merges: Default::default(),
        merged: Default::default(),
        original_sizes: Default::default(),
        warnings: Default::default(),
        runtime_pseudo_reloc: None,
        edata_offset: 0,
        script_reloc: None,
        comdats: Default::default(),
        gnu_ld: false,
        demangle: true,
        file_align: Default::default(),
        sect_align: Default::default(),
        arm64: Default::default(),
        i386: Default::default(),
        fixed: false,
        thunk_size: Default::default(),
        thunk_offsets: Default::default(),
        outsecs: Default::default(),
        out_index: Default::default(),
        placements: Default::default(),
        traditional_import: None,
        directive_aliases: Default::default(),
        alternate_by_source: Default::default(),
        weak_aliases: Default::default(),
        local_weak: Default::default(),
        coff_weak_by_source: Default::default(),
        one_hop_alternates: Default::default(),
        ctor_list_out: None,
        dtor_list_out: None,
        common_place: Default::default(),
        common_out: None,
        common_spans: Default::default(),
        forced_symbols: Default::default(),
        forced_imports: Default::default(),
        thunk_syms: Default::default(),
        idata_plan: bald_pe_import::plan(&[], 8).unwrap(),
        delay_plan: bald_pe_import::delay::plan(&[], false, false).unwrap(),
        delay_layout: None,
        idata_section: None,
        export_requests: Default::default(),
        dropped_exports: Default::default(),
        edata_plan: None,
        thunk_base: Default::default(),
        text_idx: None,
        edata_idx: None,
        debug_plan: None,
        arm64_range_thunks: Default::default(),
        order: Default::default(),
        reserves: Default::default(),
    };
    for name in [b".pdata".as_slice(), b"middle", b".rdata", b".text"] {
        let id = OutputSectionId::from_usize_unchecked(p.outsecs.len());
        p.out_index.insert(name, id);
        p.outsecs.push(OutSec {
            name: name.to_vec(),
            chars: 0x40000040,
            align: 16,
            size: 64,
            rva: 0,
            file_off: 0,
            has_raw: true,
            initialized_size: None,
        });
    }
    p.deferred_merges = match shape {
        "none" => vec![],
        "missing" => vec![(b"absent", b".rdata")],
        "single" => vec![(b".pdata", b".rdata")],
        "chain" => vec![(b".pdata", b"middle"), (b"middle", b".rdata"), (b".rdata", b".text")],
        "fan" => vec![(b".pdata", b".text"), (b"middle", b".text"), (b".rdata", b".text")],
        _ => panic!("unknown shape"),
    };
    p.placements = (0..count.div_ceil(32))
        .map(|o| {
            (0..32.min(count - o * 32))
                .map(|i| Placement {
                    out: OutputSectionId::from_usize_unchecked((o * 32 + i) % 4),
                    off: (i % 4) as u64,
                    dropped: i % 7 == 0,
                    ..Default::default()
                })
                .collect()
        })
        .collect();
    p
}

type Merged = (Vec<(usize, u64, bool)>, Vec<usize>, Vec<u64>, Vec<Option<(usize, u64)>>);

fn merged(shape: &str) -> Merged {
    let mut p = fixture(7, shape);
    bald_pe_directory_merge::apply(&mut p, &[]).unwrap();
    (
        p.placements.iter().flatten().map(|place| (place.out.index(), place.off, place.dropped)).collect(),
        p.order.iter().map(|id| id.index()).collect(),
        p.outsecs.iter().map(|out| out.size).collect(),
        p.merged.iter().map(|m| m.map(|m| (m.target.index(), m.offset))).collect(),
    )
}

#[test]
fn deferred_merges_append_sources_and_move_their_placements() {
    let (places, order, sizes, merges) = merged("single");
    assert_eq!(
        places,
        [(0, 0, true), (1, 1, false), (2, 2, false), (3, 3, false), (2, 64, false), (1, 1, false), (2, 2, false)]
    );
    assert_eq!((order, sizes), (vec![2, 3, 1], vec![64, 64, 128, 64]));
    assert_eq!(merges, [Some((2, 64)), None, None, None]);

    let (places, order, sizes, merges) = merged("chain");
    assert_eq!(
        places,
        [
            (0, 0, true),
            (3, 129, false),
            (3, 66, false),
            (3, 3, false),
            (3, 192, false),
            (3, 129, false),
            (3, 66, false)
        ]
    );
    assert_eq!((order, sizes), (vec![3], vec![64, 128, 192, 256]));
    assert_eq!(merges, [Some((1, 64)), Some((2, 64)), Some((3, 64)), None]);

    let (places, order, sizes, merges) = merged("fan");
    assert_eq!(
        places,
        [
            (0, 0, true),
            (3, 129, false),
            (3, 194, false),
            (3, 3, false),
            (3, 64, false),
            (3, 129, false),
            (3, 194, false)
        ]
    );
    assert_eq!((order, sizes), (vec![3], vec![64, 64, 64, 256]));
    assert_eq!(merges, [Some((3, 64)), Some((3, 128)), Some((3, 192)), None]);
}

#[test]
fn missing_sources_leave_placements_and_a_self_merge_is_cyclic() {
    let (places, order, sizes, merges) = merged("missing");
    assert_eq!(
        places,
        [(0, 0, true), (1, 1, false), (2, 2, false), (3, 3, false), (0, 0, false), (1, 1, false), (2, 2, false)]
    );
    assert_eq!((order, sizes), (vec![2, 0, 3, 1], vec![64; 4]));
    assert_eq!(merges, [None; 4]);
    let mut p = fixture(32, "none");
    p.deferred_merges = vec![(b".pdata", b".pdata")];
    let error = bald_pe_directory_merge::apply(&mut p, &[]).unwrap_err();
    assert_eq!(error.to_string(), "cyclic PE directory merge");
}
