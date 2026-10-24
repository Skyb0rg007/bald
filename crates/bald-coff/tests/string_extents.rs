//! Trailing file payload must never extend a declared COFF string table.
use bald_coff::CoffObject;
use bald_coff_types::SymbolId;

fn input(big: bool, length: u32, offset: u32, payload: &[u8]) -> Vec<u8> {
    let header = if big { 56 } else { 20 };
    let stride = if big { 20 } else { 18 };
    let mut bytes = vec![0; header + stride];
    if big {
        bytes[2..4].copy_from_slice(&0xffffu16.to_le_bytes());
        bytes[4..6].copy_from_slice(&2u16.to_le_bytes());
        bytes[6..8].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[12..28].copy_from_slice(&[
            0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4,
            0xdc, 0xb8,
        ]);
        bytes[48..52].copy_from_slice(&(header as u32).to_le_bytes());
        bytes[52..56].copy_from_slice(&1u32.to_le_bytes());
    } else {
        bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[8..12].copy_from_slice(&(header as u32).to_le_bytes());
        bytes[12..16].copy_from_slice(&1u32.to_le_bytes());
    }
    bytes[header + 4..header + 8].copy_from_slice(&offset.to_le_bytes());
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn exhaustive_declared_extent_and_terminator_matrix() {
    for big in [false, true] {
        for nul in 0..12 {
            let mut payload = [b'x'; 12];
            payload[nul] = 0;
            for length in 0..=16 {
                for offset in 0..=18 {
                    let bytes = input(big, length, offset, &payload);
                    let result = CoffObject::parse("extent", &bytes);
                    let valid = length >= 4
                        && offset >= 4
                        && offset <= nul as u32 + 4
                        && nul as u32 + 4 < length;
                    assert_eq!(
                        result.is_ok(),
                        valid,
                        "big={big} length={length} offset={offset} nul={nul}"
                    );
                    if let Ok(object) = result {
                        let expected = &payload[(offset - 4) as usize..nul];
                        assert_eq!(object.symbol_name_at(SymbolId::from_u32(0)), expected);
                        assert_eq!(object.symbol_name(&object.symbols[0]), expected);
                    }
                }
            }
        }
    }
}
