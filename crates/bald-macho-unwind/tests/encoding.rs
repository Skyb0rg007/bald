use bald_macho_types::UNWIND_SECOND_LEVEL_REGULAR;
use bald_macho_unwind::{UnwindEntry, encode, section_size};

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

#[test]
fn regular_pages_and_lsda_indexes_preserve_every_wire_word() {
    const PER_PAGE: usize = 511;
    let personalities = [0, 1, u32::MAX];
    for count in [0, 1, 510, 511, 512, 1022, 1023] {
        for base in [0, u32::MAX - count as u32 * 32] {
            for shape in [0, 1, 2] {
                let entries: Vec<_> = (0..count)
                    .map(|i| UnwindEntry {
                        func_off: base + i as u32 * 32,
                        encoding: (i as u32).wrapping_mul(0x9182_3105),
                        lsda_off: (shape == 2 || (shape == 1 && i % 19 == 0))
                            .then_some(u32::MAX - i as u32),
                    })
                    .collect();
                let end = base + count as u32 * 32;
                let bytes = encode(&entries, &personalities, end).unwrap();
                let lsdas: Vec<_> = entries
                    .iter()
                    .filter_map(|entry| entry.lsda_off.map(|lsda| (entry.func_off, lsda)))
                    .collect();
                assert_eq!(
                    bytes.len(),
                    section_size(count, lsdas.len(), personalities.len()).unwrap()
                );
                if count == 0 {
                    assert!(bytes.is_empty());
                    continue;
                }
                assert_eq!(word(&bytes, 0), 1);
                assert_eq!(word(&bytes, 8), 0); // no common encodings
                let pers = word(&bytes, 12) as usize;
                assert_eq!(word(&bytes, 16), personalities.len() as u32);
                for (i, &expected) in personalities.iter().enumerate() {
                    assert_eq!(word(&bytes, pers + i * 4), expected);
                }
                let index = word(&bytes, 20) as usize;
                let pages = count.div_ceil(PER_PAGE);
                assert_eq!(word(&bytes, 24) as usize, pages + 1);
                let lsda_start = index + (pages + 1) * 12;
                let sentinel = index + pages * 12;
                let pages_start = word(&bytes, sentinel + 8) as usize;
                assert_eq!(word(&bytes, sentinel), end);
                assert_eq!(word(&bytes, sentinel + 4), 0);
                assert_eq!(pages_start, lsda_start + lsdas.len() * 8);
                for (i, &(function, lsda)) in lsdas.iter().enumerate() {
                    assert_eq!(word(&bytes, lsda_start + i * 8), function);
                    assert_eq!(word(&bytes, lsda_start + i * 8 + 4), lsda);
                }
                let mut consumed = 0;
                for (i, page) in entries.chunks(PER_PAGE).enumerate() {
                    let row = index + i * 12;
                    assert_eq!(word(&bytes, row), page[0].func_off);
                    assert_eq!(word(&bytes, row + 8) as usize, lsda_start + consumed * 8);
                    consumed += page.iter().filter(|entry| entry.lsda_off.is_some()).count();
                    let offset = word(&bytes, row + 4) as usize;
                    assert_eq!(offset, pages_start + i * 4096);
                    assert_eq!(word(&bytes, offset), UNWIND_SECOND_LEVEL_REGULAR);
                    assert_eq!(
                        u16::from_le_bytes(bytes[offset + 4..offset + 6].try_into().unwrap()),
                        8
                    );
                    assert_eq!(
                        u16::from_le_bytes(bytes[offset + 6..offset + 8].try_into().unwrap())
                            as usize,
                        page.len()
                    );
                    for (j, entry) in page.iter().enumerate() {
                        assert_eq!(word(&bytes, offset + 8 + j * 8), entry.func_off);
                        assert_eq!(word(&bytes, offset + 12 + j * 8), entry.encoding);
                    }
                }
            }
        }
    }
}
