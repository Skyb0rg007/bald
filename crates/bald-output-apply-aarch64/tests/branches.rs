use bald_elf_types::{R_AARCH64_CALL26, R_AARCH64_CONDBR19, R_AARCH64_JUMP26, R_AARCH64_TSTBR14};
use bald_output_apply_aarch64::{ApplyInput, apply, apply_with_mode};

#[test]
fn branch_range_and_alignment_checks_precede_writes() {
    for (rtype, opcode, bits, lsb) in [
        (R_AARCH64_JUMP26, 0x1400_0000u32, 26, 0),
        (R_AARCH64_CALL26, 0x9400_0000, 26, 0),
        (R_AARCH64_CONDBR19, 0x5400_0001, 19, 5),
        (R_AARCH64_TSTBR14, 0xb6f8_001e, 14, 5),
    ] {
        for lld in [false, true] {
            for big_endian in [false, true] {
                let limit = 1i64 << (bits + 1);
                for displacement in [-limit - 4, -limit, -limit + 4, -4, 0, 4, limit - 4, limit] {
                    for misalignment in 0..4 {
                        let displacement = displacement + misalignment;
                        // A nonzero place/addend catches treating S as the displacement.
                        let place = 0x1_0000_0000;
                        let input = ApplyInput {
                            offset: 1,
                            rtype,
                            symbol: place + displacement - 12,
                            addend: 12,
                            place,
                            thread_pointer: 0,
                            shared: false,
                            got_slot: None,
                            got_addr: 0,
                        };
                        let mut bytes = [0xa5; 6];
                        bytes[1..5].copy_from_slice(&opcode.to_le_bytes());
                        let before = bytes;
                        let err = |message: &str| anyhow::anyhow!("{message}");
                        let result = match (lld, big_endian) {
                            (false, false) => apply::<false>(&mut bytes, input, &err),
                            (false, true) => apply::<true>(&mut bytes, input, &err),
                            (true, false) => {
                                apply_with_mode::<false>(&mut bytes, input, true, &err)
                            }
                            (true, true) => apply_with_mode::<true>(&mut bytes, input, true, &err),
                        };
                        // Both references truncate B/BL/TBZ; GNU also truncates B.cond.
                        // AArch64 BE8 instruction words retain little-endian byte order.
                        let aligned = !lld || rtype != R_AARCH64_CONDBR19 || displacement % 4 == 0;
                        let valid = (-limit..limit).contains(&displacement) && aligned;
                        assert_eq!(
                            result.is_ok(),
                            valid,
                            "type {rtype}, displacement {displacement}, lld={lld}, BE={big_endian}: {result:?}"
                        );
                        if !valid {
                            assert_eq!(bytes, before, "rejected relocation changed output");
                            continue;
                        }
                        assert_eq!(bytes[0], 0xa5);
                        assert_eq!(bytes[5], 0xa5);
                        let word = u32::from_le_bytes(bytes[1..5].try_into().unwrap());
                        let modulus = 1u32 << bits;
                        let field = (word >> lsb) % modulus;
                        let signed = (i64::from(field) + i64::from(modulus / 2))
                            % i64::from(modulus)
                            - i64::from(modulus / 2);
                        assert_eq!(signed * 4, displacement & !3);
                        for bit in 0..32 {
                            if !(lsb..lsb + bits).contains(&bit) {
                                assert_eq!((word >> bit) & 1, (opcode >> bit) & 1);
                            }
                        }
                    }
                }
            }
        }
    }
}
