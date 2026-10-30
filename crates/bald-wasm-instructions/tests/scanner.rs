use bald_test_support_wasm_instructions as support;
use bald_wasm_binary::binary::uint;
#[test]
fn opcode_catalogues_and_immediates_match_previous_walk() {
    for opcode in 0..=255 {
        for fill in [0, 1, 0x40, 0x7f, 0x80, 0xff] {
            let mut bytes = vec![0, opcode];
            bytes.extend([fill; 24]);
            bytes.extend([0xd2, 7, 0x0b]);
            for end in 1..=bytes.len() {
                support::compare(&bytes[..end]);
            }
        }
    }
    for prefix in [0xfb, 0xfc, 0xfd, 0xfe] {
        for opcode in 0..=512 {
            // The pinned previous-walk oracle predates the FP16 proposal.
            if (prefix == 0xfc && matches!(opcode, 0x30 | 0x31))
                || (prefix == 0xfd && matches!(opcode, 0x120..=0x122 | 0x130..=0x14f))
            {
                continue;
            }
            for fill in [0, 1, 0x40, 0x7f, 0x80, 0xff] {
                let mut bytes = vec![0, prefix];
                uint(&mut bytes, opcode);
                bytes.extend([fill; 20]);
                bytes.extend([0xd2, 7, 0x0b]);
                for end in 1..=bytes.len() {
                    support::compare(&bytes[..end]);
                }
            }
        }
    }
}
#[test]
fn control_locals_and_reference_encodings_match_previous_walk() {
    for bytes in [
        vec![0, 0xfb, 0x22, 0x6f, 0x0b], // ref.get_desc has a u32 type operand
        vec![0, 0xfb, 24, 0, 101, 0x65, 0x6d, 11], // shared first heap hides second index in old raw walk
        vec![0, 0xfb, 24, 0, 0, 0x62, 0, 0x70, 0x0b], // exact first heap supplies its raw operand
        vec![0],
        vec![0, 0x0b],
        vec![0, 2, 0x40],
        vec![0, 2, 0x40, 0x0b, 0x0b],
        vec![0, 4, 0x40, 5, 0x0b, 0x0b],
        vec![0, 4, 0x40, 5, 5],
        vec![0, 0x1f, 0x40, 2, 0, 0, 0, 3, 0, 0x0b, 0x0b],
        vec![0, 0x1c, 2, 0x7f, 0x63, 0, 0x0b],
        vec![1, 0, 0x63, 0x62, 0, 0x0b],
        vec![0, 0x41, 0x80, 0x80, 0x80, 0x80, 0, 0x0b],
        vec![0, 0xd0, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x0b],
    ] {
        support::compare(&bytes);
    }
    for value in 0..=255 {
        for prefix in [0x63, 0x64, 0x65] {
            support::compare(&[1, 1, prefix, value, 0, 0x0b]);
            support::compare(&[0, 2, prefix, value, 0, 0x0b]);
            support::compare(&[0, 0xd0, prefix, value, 0, 0x0b]);
        }
    }
}

#[test]
fn fp16_immediates_preserve_following_relocation_operands() {
    use bald_wasm_instructions::{Kind, scan};
    for opcode in [0x120, 0x121, 0x122].into_iter().chain(0x130..=0x14f) {
        let mut body = vec![0, 0xfd];
        uint(&mut body, opcode);
        if matches!(opcode, 0x121 | 0x122) {
            body.push(7);
        }
        let start = body.len() + 1;
        body.extend([0xd2, 5, 0x0b]);
        let mut operands = Vec::new();
        scan(&body, |operand| {
            operands.push(operand);
            Ok(())
        })
        .unwrap();
        assert_eq!(operands.len(), 1);
        assert_eq!(
            (operands[0].kind, operands[0].index, operands[0].start),
            (Kind::Function, 5, start)
        );
    }
    for opcode in [0x30, 0x31] {
        for memarg in [vec![1, 0], vec![0x41, 3, 0x80, 1]] {
            let mut body = vec![0, 0xfc, opcode];
            body.extend(&memarg);
            let start = body.len() + 1;
            body.extend([0xd2, 5, 0x0b]);
            let mut operands = Vec::new();
            scan(&body, |operand| {
                operands.push(operand);
                Ok(())
            })
            .unwrap();
            assert_eq!(operands[0].start, start);
            for end in 3..3 + memarg.len() {
                assert!(scan(&body[..end], |_| Ok(())).is_err());
            }
        }
    }
    for opcode in 0x123..0x130 {
        let mut body = vec![0, 0xfd];
        uint(&mut body, opcode);
        assert!(scan(&body, |_| Ok(())).is_err());
    }
    for opcode in [0x121, 0x122] {
        let mut body = vec![0, 0xfd];
        uint(&mut body, opcode);
        assert!(scan(&body, |_| Ok(())).is_err());
    }
}
