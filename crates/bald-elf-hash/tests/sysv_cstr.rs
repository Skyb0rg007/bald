use bald_elf_hash::{elf_hash, elf_hash_cstr};

fn reference(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .fold(0u32, |h, b| {
            let h = (h << 4).wrapping_add(u32::from(b));
            let high = h & 0xf000_0000;
            (h ^ (high >> 24)) & !high
        })
}

#[test]
fn every_terminator_position_and_slice_alignment_matches_byte_recurrence() {
    let data: Vec<u8> = (0..1024)
        .map(|i| ((i * 117 + i / 256) % 255 + 1) as u8)
        .collect();
    for start in 0..16 {
        for len in [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255,
            256, 257,
        ] {
            let mut storage = data.clone();
            for at in 0..len {
                storage[start + at] = 0;
                let name = &storage[start..start + len];
                assert_eq!(
                    elf_hash_cstr(name),
                    reference(name),
                    "start={start}, len={len}, nul={at}"
                );
                assert_eq!(elf_hash_cstr(name), elf_hash(&name[..at]));
                storage[start + at] = data[start + at];
            }
            let name = &storage[start..start + len];
            assert_eq!(
                elf_hash_cstr(name),
                reference(name),
                "unterminated start={start}, len={len}"
            );
        }
    }
}

#[test]
fn all_byte_values_including_zero_detection_borrow_edges() {
    for value in 0..=255u8 {
        let mut bytes = [value; 65];
        for at in 0..bytes.len() {
            bytes[at] = 0;
            assert_eq!(
                elf_hash_cstr(&bytes),
                reference(&bytes),
                "byte={value}, nul={at}"
            );
            bytes[at] = value;
        }
        assert_eq!(elf_hash_cstr(&bytes), reference(&bytes));
    }
    for bytes in [
        &[0, 1, 1, 1][..],
        &[1, 0, 1, 1],
        &[1, 1, 0, 1],
        &[1, 1, 1, 0],
        &[0x80, 0x81, 0xfe, 0xff],
        &[0xff, 0xfe, 0x81, 0x80],
        b"printf\0ignored",
        b"\xff\x80\0\x01\x01\x01",
    ] {
        assert_eq!(elf_hash_cstr(bytes), reference(bytes));
    }
}
