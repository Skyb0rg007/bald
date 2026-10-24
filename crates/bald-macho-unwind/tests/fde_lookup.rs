use bald_macho_unwind::{Fde, fde_offsets};

fn cie(bytes: &mut Vec<u8>, encoding: u8) -> usize {
    let at = bytes.len();
    bytes.extend_from_slice(&16u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend([1, b'z', b'R', 0, 1, 0x78, 30, 1, encoding, 0, 0, 0]);
    at
}

fn fde(bytes: &mut Vec<u8>, cie: usize, encoding: u8, address: u64) -> Fde {
    let at = bytes.len();
    let size = if encoding == 0 { 8 } else { 4 };
    bytes.extend_from_slice(&(4u32 + size * 2).to_le_bytes());
    bytes.extend_from_slice(&((at + 4 - cie) as u32).to_le_bytes());
    if encoding == 0 {
        bytes.extend_from_slice(&address.to_le_bytes());
        bytes.extend_from_slice(&8u64.to_le_bytes());
    } else {
        bytes.extend_from_slice(&((address as i64 - at as i64 - 8) as i32).to_le_bytes());
        bytes.extend_from_slice(&8u32.to_le_bytes());
    }
    Fde {
        address,
        offset: at as u32,
        length: 8,
    }
}

#[test]
fn latest_and_older_cies_use_their_own_encodings() {
    let mut bytes = Vec::new();
    let first = cie(&mut bytes, 0);
    let mut expected = vec![fde(&mut bytes, first, 0, 0x1000)];
    let second = cie(&mut bytes, 0x1b);
    expected.push(fde(&mut bytes, second, 0x1b, 0x2000));
    expected.push(fde(&mut bytes, first, 0, 0x3000));
    // A CIE with an unsupported pointer encoding must not affect older references.
    cie(&mut bytes, 0xff);
    expected.push(fde(&mut bytes, first, 0, 0x4000));
    expected.push(fde(&mut bytes, second, 0x1b, 0x5000));
    assert_eq!(fde_offsets(&bytes, 0), expected);
}
