use bald_coff::CoffObject;
use bald_coff_types::SymbolId;

fn object(big: bool, size: u32, offset: u32) -> Vec<u8> {
    let mut data = vec![0; if big { 56 } else { 20 }];
    if big {
        data[2..4].copy_from_slice(&0xffffu16.to_le_bytes());
        data[4..6].copy_from_slice(&2u16.to_le_bytes());
        data[6..8].copy_from_slice(&0x8664u16.to_le_bytes());
        data[12..28].copy_from_slice(&[
            0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4,
            0xdc, 0xb8,
        ]);
        data[48..52].copy_from_slice(&56u32.to_le_bytes());
        data[52..56].copy_from_slice(&1u32.to_le_bytes());
    } else {
        data[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        data[8..12].copy_from_slice(&20u32.to_le_bytes());
        data[12..16].copy_from_slice(&1u32.to_le_bytes());
    }
    let at = data.len();
    data.resize(at + if big { 20 } else { 18 }, 0);
    data[at + 4..at + 8].copy_from_slice(&offset.to_le_bytes());
    let end = data.len();
    data[end - 2] = 2;
    data.extend(size.to_le_bytes());
    data.extend(b"ab\0z\0outside\0");
    data
}

#[test]
fn names_never_borrow_length_prefix_or_following_payload() {
    for big in [false, true] {
        for size in 0..=12u32 {
            for offset in 0..=16u32 {
                let bytes = object(big, size, offset);
                let payload = b"ab\0z\0outside\0";
                let valid = size >= 4
                    && offset >= 4
                    && offset < size
                    && payload
                        .get((offset - 4) as usize..(size - 4) as usize)
                        .is_some_and(|tail| tail.contains(&0));
                let parsed = CoffObject::parse("matrix", &bytes);
                assert_eq!(
                    parsed.is_ok(),
                    valid,
                    "big={big} size={size} offset={offset}"
                );
                if let Ok(object) = parsed {
                    let tail = &payload[(offset - 4) as usize..];
                    let expected = &tail[..tail.iter().position(|&v| v == 0).unwrap()];
                    assert_eq!(object.symbol_name_at(SymbolId::from_u32(0)), expected);
                    assert_eq!(object.symbol_name(&object.symbols[0]), expected);
                }
            }
        }
    }
}
