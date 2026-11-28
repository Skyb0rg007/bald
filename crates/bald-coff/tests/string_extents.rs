use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use bald_coff_types::SymbolId;

fn input(big: bool, length: u32, offset: u32, payload: &[u8]) -> Vec<u8> {
    let header = if big { 56 } else { 20 };
    let stride = if big { 20 } else { 18 };
    let mut bytes = vec![0; header + stride];
    if big {
        Le::put_at::<u16>(&mut bytes, 2, 0xffffu16);
        Le::put_at(&mut bytes, 4, 2u16);
        Le::put_at::<u16>(&mut bytes, 6, 0x8664u16);
        bytes[12..28].copy_from_slice(&[
            0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8,
        ]);
        Le::put_at(&mut bytes, 48, header as u32);
        Le::put_at(&mut bytes, 52, 1u32);
    } else {
        Le::put_at::<u16>(&mut bytes, 0, 0x8664u16);
        Le::put_at(&mut bytes, 8, header as u32);
        Le::put_at(&mut bytes, 12, 1u32);
    }
    Le::put_at::<u32>(&mut bytes, header + 4, offset);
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
                    let valid = length >= 4 && offset >= 4 && offset <= nul as u32 + 4 && nul as u32 + 4 < length;
                    assert_eq!(result.is_ok(), valid, "big={big} length={length} offset={offset} nul={nul}");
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
