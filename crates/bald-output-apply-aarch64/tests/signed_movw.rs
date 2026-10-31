use bald_elf_types::{
    R_AARCH64_MOVW_PREL_G0_NC, R_AARCH64_MOVW_PREL_G1_NC, R_AARCH64_MOVW_PREL_G2_NC,
    R_AARCH64_MOVW_PREL_G3, R_AARCH64_TLSLE_MOVW_TPREL_G0_NC, R_AARCH64_TLSLE_MOVW_TPREL_G1_NC,
};
use bald_output_apply_aarch64::{ApplyInput, apply_with_mode};

#[test]
fn signed_unchecked_slices_follow_frontend_opcode_policy() {
    for (rtype, shift) in [
        (R_AARCH64_MOVW_PREL_G0_NC, 0),
        (R_AARCH64_MOVW_PREL_G1_NC, 16),
        (R_AARCH64_MOVW_PREL_G2_NC, 32),
        (R_AARCH64_TLSLE_MOVW_TPREL_G0_NC, 0),
        (R_AARCH64_TLSLE_MOVW_TPREL_G1_NC, 16),
        (R_AARCH64_MOVW_PREL_G3, 48),
    ] {
        for value in [-4i64, 0, 0x10000, 0x20000] {
            for opcode in [0xd2800005u32, 0xf2800005] {
                for lld in [false, true] {
                    let mut bytes = opcode.to_le_bytes();
                    apply_with_mode::<false>(
                        &mut bytes,
                        ApplyInput {
                            offset: 0,
                            rtype,
                            symbol: value,
                            addend: 0,
                            place: 0,
                            thread_pointer: 0,
                            shared: false,
                            got_slot: None,
                            got_addr: 0,
                        },
                        lld,
                        &|s| anyhow::anyhow!("{s}"),
                    )
                    .unwrap();
                    let movk = opcode == 0xf2800005;
                    let negative = !movk
                        && if lld {
                            shift != 48 && (value >> shift) & 0x10000 != 0
                        } else {
                            shift == 48 && value < 0
                        };
                    let expected_opcode = if movk {
                        opcode
                    } else if negative {
                        opcode & !(1 << 30)
                    } else {
                        opcode
                    };
                    let immediate = if negative {
                        !value >> shift
                    } else {
                        value >> shift
                    };
                    assert_eq!(
                        u32::from_le_bytes(bytes),
                        (expected_opcode & !(0xffff << 5)) | ((immediate as u32 & 0xffff) << 5)
                    );
                }
            }
        }
    }
}
