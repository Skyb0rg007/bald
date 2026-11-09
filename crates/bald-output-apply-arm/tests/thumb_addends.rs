use bald_elf_arm::{
    R_ARM_MOVT_ABS, R_ARM_MOVW_ABS_NC, R_ARM_REL32, R_ARM_THM_MOVT_ABS, R_ARM_THM_MOVW_ABS_NC, rel_addend,
};
use bald_elf_types::R_ARM_ABS32;
use bald_output_apply_arm::{ApplyInput, TlsDesc, apply};

#[test]
fn gnu_applies_the_thumb_state_bit_after_odd_addends() {
    for rtype in
        [R_ARM_ABS32, R_ARM_REL32, R_ARM_MOVW_ABS_NC, R_ARM_MOVT_ABS, R_ARM_THM_MOVW_ABS_NC, R_ARM_THM_MOVT_ABS]
    {
        for lld in [false, true] {
            let input = ApplyInput {
                static_base: 0,
                offset: 0,
                rtype,
                symbol: 0x1_ffff,
                addend: 1,
                place: 0,
                thread_pointer: 0,
                tls_block: 0,
                got: 0,
                got_slot: None,
                tls_desc: TlsDesc::Local,
                undef_weak: false,
                thumb_target: true,
                plt_entry: false,
                thunk: None,
                symbolic: false,
                fix_v4bx: false,
                v4bx_interworking: false,
                cpu_arch: 10,
                no_blx: false,
                lld,
            };
            let mut bytes = [0; 4];
            apply::<false>(&mut bytes, input, &|message| anyhow::anyhow!("{message}")).unwrap();
            let expected = if lld { 0x2_0000 } else { 0x1_ffff };
            let decoded = rel_addend::<false>(rtype, &bytes, 0);
            let expected = match rtype {
                R_ARM_MOVT_ABS | R_ARM_THM_MOVT_ABS => expected >> 16,
                R_ARM_MOVW_ABS_NC | R_ARM_THM_MOVW_ABS_NC => -i64::from(!lld),
                _ => expected,
            };
            assert_eq!(decoded, expected, "rtype={rtype}, lld={lld}");
        }
    }
}
