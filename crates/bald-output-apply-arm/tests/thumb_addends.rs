//! GNU ARM code pointers keep the Thumb tag outside addend arithmetic.
use bald_elf_arm::encode::write;
use bald_elf_arm::{
    R_ARM_MOVT_ABS, R_ARM_MOVT_PREL, R_ARM_MOVW_ABS_NC, R_ARM_MOVW_PREL_NC, R_ARM_PREL31, R_ARM_REL32,
    R_ARM_THM_MOVT_ABS, R_ARM_THM_MOVT_PREL, R_ARM_THM_MOVW_ABS_NC, R_ARM_THM_MOVW_PREL_NC, field, load, rel_addend,
};
use bald_elf_types::R_ARM_ABS32;
use bald_output_apply_arm::{ApplyInput, TlsDesc, apply};
fn check<const BE: bool>(rtype: u32, symbol: i64, addend: i64, lld: bool) {
    let mut dst = [0u8; 4];
    let input = ApplyInput {
        static_base: 0,
        offset: 0,
        rtype,
        symbol,
        addend,
        place: 0x1000,
        thread_pointer: 0x2_0000,
        tls_block: 0x2_0008,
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
    apply::<BE>(&mut dst, input, &|msg| anyhow::anyhow!("{msg}")).unwrap();
    let value = if lld { symbol + addend } else { ((symbol & !1) + addend) | 1 };
    let relative = matches!(
        rtype,
        R_ARM_REL32
            | R_ARM_PREL31
            | R_ARM_MOVW_PREL_NC
            | R_ARM_MOVT_PREL
            | R_ARM_THM_MOVW_PREL_NC
            | R_ARM_THM_MOVT_PREL
    );
    let value = if relative { value - 0x1000 } else { value };
    let value = if matches!(rtype, R_ARM_MOVT_ABS | R_ARM_MOVT_PREL | R_ARM_THM_MOVT_ABS | R_ARM_THM_MOVT_PREL) {
        value >> 16
    } else {
        value
    };
    let field = field(rtype).unwrap();
    assert_eq!(
        load::<BE>(&dst, field),
        write(field, 0, value as u32),
        "type {rtype}, S={symbol:x}, A={addend}, LLD={lld}, BE={BE}"
    );
}
#[test]
fn thumb_odd_addends_and_halfword_carries_preserve_personality_and_byte_order() {
    for kind in [
        R_ARM_ABS32,
        R_ARM_REL32,
        R_ARM_PREL31,
        R_ARM_MOVW_ABS_NC,
        R_ARM_MOVT_ABS,
        R_ARM_MOVW_PREL_NC,
        R_ARM_MOVT_PREL,
        R_ARM_THM_MOVW_ABS_NC,
        R_ARM_THM_MOVT_ABS,
        R_ARM_THM_MOVW_PREL_NC,
        R_ARM_THM_MOVT_PREL,
    ] {
        for symbol in [0x2001, 0xffff, 0x10001] {
            for addend in [-3, -2, -1, 0, 1, 2, 3] {
                for lld in [false, true] {
                    check::<false>(kind, symbol, addend, lld);
                    check::<true>(kind, symbol, addend, lld);
                }
            }
        }
    }
}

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
