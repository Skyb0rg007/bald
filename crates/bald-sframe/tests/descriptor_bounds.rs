use bald_sframe::merge_relocatable;

#[test]
fn descriptors_cannot_be_shared_across_input_tables() {
    for big in [false, true] {
        let mut bytes = vec![0; 100];
        for (start, count, fde_offset, fre_offset) in [(0, 1u32, 32u32, 0u32), (32, 2, 0, 40)] {
            bytes[start..start + 2].copy_from_slice(&if big {
                0xdee2u16.to_be_bytes()
            } else {
                0xdee2u16.to_le_bytes()
            });
            bytes[start + 2..start + 7].copy_from_slice(&[2, 0, 3, 0, 0xf8]);
            for (at, value) in [(8, count), (20, fde_offset), (24, fre_offset)] {
                bytes[start + at..start + at + 4].copy_from_slice(&if big {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                });
            }
        }
        // The first table points at offset 60, which belongs to the second.
        let mut relocations = [60; 18];
        let expected = bytes.clone();
        assert!(!merge_relocatable(&mut bytes, big, &mut relocations));
        assert_eq!(bytes, expected);
        assert_eq!(relocations, [60; 18]);
    }
}
