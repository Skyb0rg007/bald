use bald_pe_write_plan::Placement;
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;
use bald_test_support_pe_prepared::{MergeShape, merge_fixture};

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
        let mut p = fixture(0, MergeShape::None);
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

fn fixture(count: usize, shape: MergeShape) -> Prepared<'static> {
    Prepared { demangle: true, ..merge_fixture(count, shape) }
}

type Merged = (Vec<(usize, u64, bool)>, Vec<usize>, Vec<u64>, Vec<Option<(usize, u64)>>);

fn merged(shape: MergeShape) -> Merged {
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
    let (places, order, sizes, merges) = merged(MergeShape::Single);
    assert_eq!(
        places,
        [(0, 0, true), (1, 1, false), (2, 2, false), (3, 3, false), (2, 64, false), (1, 1, false), (2, 2, false)]
    );
    assert_eq!((order, sizes), (vec![2, 3, 1], vec![64, 64, 128, 64]));
    assert_eq!(merges, [Some((2, 64)), None, None, None]);

    let (places, order, sizes, merges) = merged(MergeShape::Chain);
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

    let (places, order, sizes, merges) = merged(MergeShape::Fan);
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
    let (places, order, sizes, merges) = merged(MergeShape::Missing);
    assert_eq!(
        places,
        [(0, 0, true), (1, 1, false), (2, 2, false), (3, 3, false), (0, 0, false), (1, 1, false), (2, 2, false)]
    );
    assert_eq!((order, sizes), (vec![2, 0, 3, 1], vec![64; 4]));
    assert_eq!(merges, [None; 4]);
    let mut p = fixture(32, MergeShape::None);
    p.deferred_merges = vec![(b".pdata", b".pdata")];
    let error = bald_pe_directory_merge::apply(&mut p, &[]).unwrap_err();
    assert_eq!(error.to_string(), "cyclic PE directory merge");
}
