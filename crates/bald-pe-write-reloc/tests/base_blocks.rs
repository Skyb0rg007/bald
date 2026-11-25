use bald_pe_write_reloc::build_reloc;
use std::collections::BTreeMap;

/// The PE base-relocation table as the format defines it: one block per
/// 4 KiB page in RVA order, each a page RVA, a block size and a 16-bit
/// `kind << 12 | offset` entry per site (equal RVAs in input order), padded
/// to four bytes with an ABSOLUTE entry.
fn table(sites: &[(u64, u16)]) -> Vec<u8> {
    let mut pages = BTreeMap::<u64, Vec<u16>>::new();
    let mut sorted = sites.to_vec();
    sorted.sort_by_key(|&(rva, _)| rva);
    for (rva, kind) in sorted {
        pages.entry(rva & !0xfff).or_default().push(kind << 12 | (rva & 0xfff) as u16);
    }
    let mut out = Vec::new();
    for (page, mut entries) in pages {
        if entries.len() % 2 == 1 {
            entries.push(0);
        }
        out.extend_from_slice(&(page as u32).to_le_bytes());
        out.extend_from_slice(&(8 + 2 * entries.len() as u32).to_le_bytes());
        for entry in entries {
            out.extend_from_slice(&entry.to_le_bytes());
        }
    }
    out
}

#[test]
fn pages_padding_duplicates_and_input_order_follow_the_format() {
    let mut seed = 0x12345678u64;
    for case in 0..400 {
        let mut sites = Vec::new();
        for _ in 0..case * 7 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let rva = match case % 4 {
                0 => (seed >> 32) % 64,
                1 => (seed >> 32) % 4096,
                2 => ((seed >> 32) % 4096) * 4096,
                _ => u64::from((seed >> 32) as u32),
            };
            sites.push((rva, (seed & 15) as u16));
        }
        assert_eq!(build_reloc(&sites).unwrap(), table(&sites), "case {case}");
    }
    assert_eq!(build_reloc(&[]).unwrap(), b"");
    let sites = [(0xffff_ffff, 10), (0, 3), (4095, 0), (4096, 15)];
    let expected = [
        &[0, 0, 0, 0, 12, 0, 0, 0, 0, 0x30, 0xff, 0x0f][..],
        &[0, 0x10, 0, 0, 12, 0, 0, 0, 0, 0xf0, 0, 0],
        &[0, 0xf0, 0xff, 0xff, 12, 0, 0, 0, 0xff, 0xaf, 0, 0],
    ]
    .concat();
    assert_eq!(build_reloc(&sites).unwrap(), expected);
    let duplicates = [(0x1234, 3), (0x1234, 10), (0x1234, 0)];
    assert_eq!(build_reloc(&duplicates).unwrap(), [0, 0x10, 0, 0, 16, 0, 0, 0, 0x34, 0x32, 0x34, 0xa2, 0x34, 2, 0, 0]);
}

#[test]
fn invalid_rvas_and_kinds_report_the_first_error_in_rva_order() {
    let kind = |kind| Err(format!("PE base relocation kind {kind:#x} exceeds four bits"));
    for (sites, expected) in [
        (vec![(0x1000, 16)], kind(16)),
        (
            vec![(u64::MAX, 10)],
            Err("PE base-relocation RVA exceeds u32: number too large to fit in target type".into()),
        ),
        (vec![(u64::MAX, 16)], kind(16)),
        (vec![(1 << 32, 10), (0x1000, 16)], kind(16)),
        (vec![(1 << 32, 16), (0x1000, 10)], kind(16)),
        (vec![(0x1000, 17), (0x1000, 16)], kind(17)),
    ] {
        assert_eq!(build_reloc(&sites).map_err(|error| format!("{error:#}")), expected, "{sites:?}");
    }
}
