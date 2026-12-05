use bald_sframe::{merge_relocatable, merge_relocatable_checked};

fn table(big: bool, cfa: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(if big { 0xdee2u16.to_be_bytes() } else { 0xdee2u16.to_le_bytes() });
    bytes.extend([3, 4, 3, 0, 0xf8, 0]);
    for word in [1u32, 1, 8, 0, 16] {
        bytes.extend(if big { word.to_be_bytes() } else { word.to_le_bytes() });
    }
    bytes.extend([0; 8]); // relocated function start
    bytes.extend(if big { 16u32.to_be_bytes() } else { 16u32.to_le_bytes() });
    bytes.extend([0; 4]); // first row block
    bytes.extend(if big { 1u16.to_be_bytes() } else { 1u16.to_le_bytes() });
    bytes.extend([0x90, 1, 16, 0, 3, cfa]); // signal, repeating PC, info2, then one row
    bytes
}

#[test]
fn merging_v3_preserves_attributes_rows_and_relocations_in_both_byte_orders() {
    for big in [true, false] {
        let first = table(big, 8);
        let second = table(big, 16);
        let mut bytes = first.clone();
        // A previous partial link can leave extra zero padding.
        bytes.resize(80, 0);
        bytes.extend(&second);
        let mut offsets = [108, 28];
        assert!(merge_relocatable(&mut bytes, big, &mut offsets));
        assert_eq!(offsets, [44, 28]);
        assert_eq!(bytes[3], 4); // PC-relative, in input order
        assert_eq!(&bytes[60..68], &first[44..]);
        assert_eq!(&bytes[68..76], &second[44..]);
        assert_eq!(&bytes[56..60], &if big { 8u32.to_be_bytes() } else { 8u32.to_le_bytes() });
        assert!(bytes[76..].iter().all(|&b| b == 0));
    }
}

#[test]
fn row_attributes_must_fit_in_the_declared_block() {
    for len in 0..8 {
        let mut bytes = table(false, 8);
        bytes[16] = len;
        let before = bytes.clone();
        let mut offsets = [28];
        assert!(!merge_relocatable(&mut bytes, false, &mut offsets));
        assert_eq!(before, bytes);
        assert_eq!(offsets, [28]);
    }
}

#[test]
fn mixing_versions_in_a_partial_link_is_an_error() {
    let mut bytes = table(false, 8);
    bytes.resize(56, 0);
    bytes.extend([0xe2, 0xde, 2, 0, 3, 0, 0xf8, 0]);
    bytes.extend([0; 20]);
    let before = bytes.clone();
    assert!(merge_relocatable_checked(&mut bytes, false, &mut [28]).is_err());
    assert_eq!(bytes, before);
}
