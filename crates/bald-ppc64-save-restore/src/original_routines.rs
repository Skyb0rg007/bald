//! Original pointer-based table retained only to verify the packed representation.
const ORIGINAL: [(&str, u32); 180] = [
    ("_savegpr0_14", 0xf9c1_ff70), // std r14,-144(r1)
    ("_savegpr0_15", 0xf9e1_ff78), // std r15,-136(r1)
    ("_savegpr0_16", 0xfa01_ff80), // std r16,-128(r1)
    ("_savegpr0_17", 0xfa21_ff88), // std r17,-120(r1)
    ("_savegpr0_18", 0xfa41_ff90), // std r18,-112(r1)
    ("_savegpr0_19", 0xfa61_ff98), // std r19,-104(r1)
    ("_savegpr0_20", 0xfa81_ffa0), // std r20,-96(r1)
    ("_savegpr0_21", 0xfaa1_ffa8), // std r21,-88(r1)
    ("_savegpr0_22", 0xfac1_ffb0), // std r22,-80(r1)
    ("_savegpr0_23", 0xfae1_ffb8), // std r23,-72(r1)
    ("_savegpr0_24", 0xfb01_ffc0), // std r24,-64(r1)
    ("_savegpr0_25", 0xfb21_ffc8), // std r25,-56(r1)
    ("_savegpr0_26", 0xfb41_ffd0), // std r26,-48(r1)
    ("_savegpr0_27", 0xfb61_ffd8), // std r27,-40(r1)
    ("_savegpr0_28", 0xfb81_ffe0), // std r28,-32(r1)
    ("_savegpr0_29", 0xfba1_ffe8), // std r29,-24(r1)
    ("_savegpr0_30", 0xfbc1_fff0), // std r30,-16(r1)
    ("_savegpr0_31", 0xfbe1_fff8), // std r31,-8(r1)
    ("", 0xf801_0010),             // std r0,16(r1)
    ("", 0x4e80_0020),             // blr
    ("_restgpr0_14", 0xe9c1_ff70), // ld r14,-144(r1)
    ("_restgpr0_15", 0xe9e1_ff78), // ld r15,-136(r1)
    ("_restgpr0_16", 0xea01_ff80), // ld r16,-128(r1)
    ("_restgpr0_17", 0xea21_ff88), // ld r17,-120(r1)
    ("_restgpr0_18", 0xea41_ff90), // ld r18,-112(r1)
    ("_restgpr0_19", 0xea61_ff98), // ld r19,-104(r1)
    ("_restgpr0_20", 0xea81_ffa0), // ld r20,-96(r1)
    ("_restgpr0_21", 0xeaa1_ffa8), // ld r21,-88(r1)
    ("_restgpr0_22", 0xeac1_ffb0), // ld r22,-80(r1)
    ("_restgpr0_23", 0xeae1_ffb8), // ld r23,-72(r1)
    ("_restgpr0_24", 0xeb01_ffc0), // ld r24,-64(r1)
    ("_restgpr0_25", 0xeb21_ffc8), // ld r25,-56(r1)
    ("_restgpr0_26", 0xeb41_ffd0), // ld r26,-48(r1)
    ("_restgpr0_27", 0xeb61_ffd8), // ld r27,-40(r1)
    ("_restgpr0_28", 0xeb81_ffe0), // ld r28,-32(r1)
    ("_restgpr0_29", 0xe801_0010), // ld r0,16(r1)
    ("", 0xeba1_ffe8),             // ld r29,-24(r1)
    ("", 0x7c08_03a6),             // mtlr r0
    ("", 0xebc1_fff0),             // ld r30,-16(r1)
    ("", 0xebe1_fff8),             // ld r31,-8(r1)
    ("", 0x4e80_0020),             // blr
    ("_restgpr0_30", 0xebc1_fff0), // ld r30,-16(r1)
    ("_restgpr0_31", 0xe801_0010), // ld r0,16(r1)
    ("", 0xebe1_fff8),             // ld r31,-8(r1)
    ("", 0x7c08_03a6),             // mtlr r0
    ("", 0x4e80_0020),             // blr
    ("_savegpr1_14", 0xf9cc_ff70), // std r14,-144(r12)
    ("_savegpr1_15", 0xf9ec_ff78), // std r15,-136(r12)
    ("_savegpr1_16", 0xfa0c_ff80), // std r16,-128(r12)
    ("_savegpr1_17", 0xfa2c_ff88), // std r17,-120(r12)
    ("_savegpr1_18", 0xfa4c_ff90), // std r18,-112(r12)
    ("_savegpr1_19", 0xfa6c_ff98), // std r19,-104(r12)
    ("_savegpr1_20", 0xfa8c_ffa0), // std r20,-96(r12)
    ("_savegpr1_21", 0xfaac_ffa8), // std r21,-88(r12)
    ("_savegpr1_22", 0xfacc_ffb0), // std r22,-80(r12)
    ("_savegpr1_23", 0xfaec_ffb8), // std r23,-72(r12)
    ("_savegpr1_24", 0xfb0c_ffc0), // std r24,-64(r12)
    ("_savegpr1_25", 0xfb2c_ffc8), // std r25,-56(r12)
    ("_savegpr1_26", 0xfb4c_ffd0), // std r26,-48(r12)
    ("_savegpr1_27", 0xfb6c_ffd8), // std r27,-40(r12)
    ("_savegpr1_28", 0xfb8c_ffe0), // std r28,-32(r12)
    ("_savegpr1_29", 0xfbac_ffe8), // std r29,-24(r12)
    ("_savegpr1_30", 0xfbcc_fff0), // std r30,-16(r12)
    ("_savegpr1_31", 0xfbec_fff8), // std r31,-8(r12)
    ("", 0x4e80_0020),             // blr
    ("_restgpr1_14", 0xe9cc_ff70), // ld r14,-144(r12)
    ("_restgpr1_15", 0xe9ec_ff78), // ld r15,-136(r12)
    ("_restgpr1_16", 0xea0c_ff80), // ld r16,-128(r12)
    ("_restgpr1_17", 0xea2c_ff88), // ld r17,-120(r12)
    ("_restgpr1_18", 0xea4c_ff90), // ld r18,-112(r12)
    ("_restgpr1_19", 0xea6c_ff98), // ld r19,-104(r12)
    ("_restgpr1_20", 0xea8c_ffa0), // ld r20,-96(r12)
    ("_restgpr1_21", 0xeaac_ffa8), // ld r21,-88(r12)
    ("_restgpr1_22", 0xeacc_ffb0), // ld r22,-80(r12)
    ("_restgpr1_23", 0xeaec_ffb8), // ld r23,-72(r12)
    ("_restgpr1_24", 0xeb0c_ffc0), // ld r24,-64(r12)
    ("_restgpr1_25", 0xeb2c_ffc8), // ld r25,-56(r12)
    ("_restgpr1_26", 0xeb4c_ffd0), // ld r26,-48(r12)
    ("_restgpr1_27", 0xeb6c_ffd8), // ld r27,-40(r12)
    ("_restgpr1_28", 0xeb8c_ffe0), // ld r28,-32(r12)
    ("_restgpr1_29", 0xebac_ffe8), // ld r29,-24(r12)
    ("_restgpr1_30", 0xebcc_fff0), // ld r30,-16(r12)
    ("_restgpr1_31", 0xebec_fff8), // ld r31,-8(r12)
    ("", 0x4e80_0020),             // blr
    ("_savefpr_14", 0xd9c1_ff70),  // stfd f14,-144(r1)
    ("_savefpr_15", 0xd9e1_ff78),  // stfd f15,-136(r1)
    ("_savefpr_16", 0xda01_ff80),  // stfd f16,-128(r1)
    ("_savefpr_17", 0xda21_ff88),  // stfd f17,-120(r1)
    ("_savefpr_18", 0xda41_ff90),  // stfd f18,-112(r1)
    ("_savefpr_19", 0xda61_ff98),  // stfd f19,-104(r1)
    ("_savefpr_20", 0xda81_ffa0),  // stfd f20,-96(r1)
    ("_savefpr_21", 0xdaa1_ffa8),  // stfd f21,-88(r1)
    ("_savefpr_22", 0xdac1_ffb0),  // stfd f22,-80(r1)
    ("_savefpr_23", 0xdae1_ffb8),  // stfd f23,-72(r1)
    ("_savefpr_24", 0xdb01_ffc0),  // stfd f24,-64(r1)
    ("_savefpr_25", 0xdb21_ffc8),  // stfd f25,-56(r1)
    ("_savefpr_26", 0xdb41_ffd0),  // stfd f26,-48(r1)
    ("_savefpr_27", 0xdb61_ffd8),  // stfd f27,-40(r1)
    ("_savefpr_28", 0xdb81_ffe0),  // stfd f28,-32(r1)
    ("_savefpr_29", 0xdba1_ffe8),  // stfd f29,-24(r1)
    ("_savefpr_30", 0xdbc1_fff0),  // stfd f30,-16(r1)
    ("_savefpr_31", 0xdbe1_fff8),  // stfd f31,-8(r1)
    ("", 0xf801_0010),             // std r0,16(r1)
    ("", 0x4e80_0020),             // blr
    ("_restfpr_14", 0xc9c1_ff70),  // lfd f14,-144(r1)
    ("_restfpr_15", 0xc9e1_ff78),  // lfd f15,-136(r1)
    ("_restfpr_16", 0xca01_ff80),  // lfd f16,-128(r1)
    ("_restfpr_17", 0xca21_ff88),  // lfd f17,-120(r1)
    ("_restfpr_18", 0xca41_ff90),  // lfd f18,-112(r1)
    ("_restfpr_19", 0xca61_ff98),  // lfd f19,-104(r1)
    ("_restfpr_20", 0xca81_ffa0),  // lfd f20,-96(r1)
    ("_restfpr_21", 0xcaa1_ffa8),  // lfd f21,-88(r1)
    ("_restfpr_22", 0xcac1_ffb0),  // lfd f22,-80(r1)
    ("_restfpr_23", 0xcae1_ffb8),  // lfd f23,-72(r1)
    ("_restfpr_24", 0xcb01_ffc0),  // lfd f24,-64(r1)
    ("_restfpr_25", 0xcb21_ffc8),  // lfd f25,-56(r1)
    ("_restfpr_26", 0xcb41_ffd0),  // lfd f26,-48(r1)
    ("_restfpr_27", 0xcb61_ffd8),  // lfd f27,-40(r1)
    ("_restfpr_28", 0xcb81_ffe0),  // lfd f28,-32(r1)
    ("_restfpr_29", 0xe801_0010),  // ld r0,16(r1)
    ("", 0xcba1_ffe8),             // lfd f29,-24(r1)
    ("", 0x7c08_03a6),             // mtlr r0
    ("", 0xcbc1_fff0),             // lfd f30,-16(r1)
    ("", 0xcbe1_fff8),             // lfd f31,-8(r1)
    ("", 0x4e80_0020),             // blr
    ("_restfpr_30", 0xcbc1_fff0),  // lfd f30,-16(r1)
    ("_restfpr_31", 0xe801_0010),  // ld r0,16(r1)
    ("", 0xcbe1_fff8),             // lfd f31,-8(r1)
    ("", 0x7c08_03a6),             // mtlr r0
    ("", 0x4e80_0020),             // blr
    ("_savevr_20", 0x3980_ff40),   // li r12,-192
    ("", 0x7e8c_01ce),             // stvx v20,r12,r0
    ("_savevr_21", 0x3980_ff50),   // li r12,-176
    ("", 0x7eac_01ce),             // stvx v21,r12,r0
    ("_savevr_22", 0x3980_ff60),   // li r12,-160
    ("", 0x7ecc_01ce),             // stvx v22,r12,r0
    ("_savevr_23", 0x3980_ff70),   // li r12,-144
    ("", 0x7eec_01ce),             // stvx v23,r12,r0
    ("_savevr_24", 0x3980_ff80),   // li r12,-128
    ("", 0x7f0c_01ce),             // stvx v24,r12,r0
    ("_savevr_25", 0x3980_ff90),   // li r12,-112
    ("", 0x7f2c_01ce),             // stvx v25,r12,r0
    ("_savevr_26", 0x3980_ffa0),   // li r12,-96
    ("", 0x7f4c_01ce),             // stvx v26,r12,r0
    ("_savevr_27", 0x3980_ffb0),   // li r12,-80
    ("", 0x7f6c_01ce),             // stvx v27,r12,r0
    ("_savevr_28", 0x3980_ffc0),   // li r12,-64
    ("", 0x7f8c_01ce),             // stvx v28,r12,r0
    ("_savevr_29", 0x3980_ffd0),   // li r12,-48
    ("", 0x7fac_01ce),             // stvx v29,r12,r0
    ("_savevr_30", 0x3980_ffe0),   // li r12,-32
    ("", 0x7fcc_01ce),             // stvx v30,r12,r0
    ("_savevr_31", 0x3980_fff0),   // li r12,-16
    ("", 0x7fec_01ce),             // stvx v31,r12,r0
    ("", 0x4e80_0020),             // blr
    ("_restvr_20", 0x3980_ff40),   // li r12,-192
    ("", 0x7e8c_00ce),             // lvx v20,r12,r0
    ("_restvr_21", 0x3980_ff50),   // li r12,-176
    ("", 0x7eac_00ce),             // lvx v21,r12,r0
    ("_restvr_22", 0x3980_ff60),   // li r12,-160
    ("", 0x7ecc_00ce),             // lvx v22,r12,r0
    ("_restvr_23", 0x3980_ff70),   // li r12,-144
    ("", 0x7eec_00ce),             // lvx v23,r12,r0
    ("_restvr_24", 0x3980_ff80),   // li r12,-128
    ("", 0x7f0c_00ce),             // lvx v24,r12,r0
    ("_restvr_25", 0x3980_ff90),   // li r12,-112
    ("", 0x7f2c_00ce),             // lvx v25,r12,r0
    ("_restvr_26", 0x3980_ffa0),   // li r12,-96
    ("", 0x7f4c_00ce),             // lvx v26,r12,r0
    ("_restvr_27", 0x3980_ffb0),   // li r12,-80
    ("", 0x7f6c_00ce),             // lvx v27,r12,r0
    ("_restvr_28", 0x3980_ffc0),   // li r12,-64
    ("", 0x7f8c_00ce),             // lvx v28,r12,r0
    ("_restvr_29", 0x3980_ffd0),   // li r12,-48
    ("", 0x7fac_00ce),             // lvx v29,r12,r0
    ("_restvr_30", 0x3980_ffe0),   // li r12,-32
    ("", 0x7fcc_00ce),             // lvx v30,r12,r0
    ("_restvr_31", 0x3980_fff0),   // li r12,-16
    ("", 0x7fec_00ce),             // lvx v31,r12,r0
    ("", 0x4e80_0020),             // blr
];

#[test]
fn packed_routines_match_every_original_name_and_opcode() {
    assert_eq!(super::ROUTINES.len(), ORIGINAL.len());
    for (index, (&(start, len, opcode), &(name, original_opcode))) in super::ROUTINES.iter().zip(&ORIGINAL).enumerate()
    {
        let start = usize::from(start);
        assert_eq!(&super::NAMES[start..start + usize::from(len)], name, "entry {index}");
        assert_eq!(opcode, original_opcode, "entry {index}");
    }
}

#[test]
fn every_copied_tail_matches_the_original_code_through_its_return() {
    for start in 0..ORIGINAL.len() {
        let end = start + ORIGINAL[start..].iter().position(|&(_, word)| word == 0x4e80_0020).unwrap() + 1;
        let expected = &ORIGINAL[start..end];
        for big in [false, true] {
            let body = super::routine(0x1000 + start as u64 * 4, Some(0x1000)).unwrap();
            assert_eq!(body.byte_len(), expected.len() * 4);
            let mut bytes = vec![0xa5; body.byte_len() + 4];
            body.write(&mut bytes, big);
            for (actual, &(_, word)) in bytes[..body.byte_len()].as_chunks::<4>().0.iter().zip(expected) {
                assert_eq!(*actual, if big { word.to_be_bytes() } else { word.to_le_bytes() });
            }
            assert_eq!(&bytes[body.byte_len()..], &[0xa5; 4]);
        }
    }
}

#[test]
fn only_the_reserved_generated_member_supplies_copies() {
    assert!(super::is_generated_member(super::MEMBER_NAME, u32::MAX - 1));
    assert!(!super::is_generated_member(super::MEMBER_NAME, 1024));
    assert!(!super::is_generated_member("_savegpr0_14", u32::MAX - 1));
    for target in [0xffc, 0x1001, 0x12d0, u64::MAX] {
        assert!(super::routine(target, Some(0x1000)).is_none());
    }
    assert!(super::routine(0x1000, None).is_none());
}
