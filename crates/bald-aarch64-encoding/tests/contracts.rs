use bald_aarch64_encoding::{adr_immediate, patch_adr, patch_field};

#[test]
fn every_field_shape_replaces_only_its_own_bits() {
    for width in 1..=32 {
        for lsb in 0..=32 - width {
            for instruction in [0, u32::MAX, 0xaaaa_aaaa, 0x5555_5555, 0x1234_5678] {
                for value in [0, u32::MAX].into_iter().chain((0..32).map(|b| 1 << b)) {
                    let patched = patch_field(instruction, lsb, width, value);
                    // Compare individual bits, independently of the mask-and-OR
                    // implementation. Include fields spanning the full word.
                    for bit in 0..32 {
                        let expected = if (lsb..lsb + width).contains(&bit) {
                            (value >> (bit - lsb)) & 1
                        } else {
                            (instruction >> bit) & 1
                        };
                        assert_eq!((patched >> bit) & 1, expected);
                    }
                    assert_eq!(patch_field(patched, lsb, width, value), patched);
                    assert_eq!(
                        patch_field(patched, lsb, width, 0),
                        patch_field(instruction, lsb, width, 0)
                    );
                }
            }
        }
    }
}

#[test]
fn adr_split_field_truncation_and_signed_decode() {
    let positions = [
        29, 30, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
    ];
    for instruction in [0, u32::MAX, 0xaaaa_aaaa, 0x5555_5555]
        .into_iter()
        .chain((0..32).map(|b| 1 << b))
    {
        let unsigned: i64 = positions
            .iter()
            .enumerate()
            .map(|(bit, position)| i64::from((instruction >> position) & 1) * 2i64.pow(bit as u32))
            .sum();
        let signed = (unsigned + (1 << 20)).rem_euclid(1 << 21) - (1 << 20);
        assert_eq!(adr_immediate(instruction), signed);
        for immediate in [
            i64::MIN,
            -(1 << 21),
            -(1 << 20) - 1,
            -(1 << 20),
            -1,
            0,
            1,
            (1 << 20) - 1,
            1 << 20,
            1 << 21,
            i64::MAX,
        ] {
            let patched = patch_adr(instruction, immediate);
            for bit in 0..32 {
                let expected = match positions.iter().position(|&position| position == bit) {
                    Some(source) => ((immediate as u64 >> source) & 1) as u32,
                    None => (instruction >> bit) & 1,
                };
                assert_eq!((patched >> bit) & 1, expected);
            }
            let unsigned = immediate.rem_euclid(1 << 21);
            let signed = (unsigned + (1 << 20)).rem_euclid(1 << 21) - (1 << 20);
            assert_eq!(adr_immediate(patched), signed);
        }
    }
}
