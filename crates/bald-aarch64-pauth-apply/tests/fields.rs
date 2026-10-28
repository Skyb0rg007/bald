use bald_aarch64_pauth_apply::apply;
use bald_aarch64_pauth_relocs::{
    R_AARCH64_AUTH_ABS64, R_AARCH64_AUTH_GOT_ADR_PREL_LO21, R_AARCH64_AUTH_GOT_LD_PREL19,
    R_AARCH64_AUTH_LD64_GOTOFF_LO15, R_AARCH64_AUTH_LD64_GOTPAGE_LO15,
    R_AARCH64_AUTH_MOVW_GOTOFF_G0, R_AARCH64_AUTH_MOVW_GOTOFF_G3, R_AARCH64_AUTH_TLSDESC_CALL,
};

fn instruction(kind: u32, slot: u64, got: u64) -> anyhow::Result<u32> {
    let mut bytes = 0xd280_001fu32.to_le_bytes();
    apply(&mut bytes, 0, kind, 0, slot, got)?;
    Ok(u32::from_le_bytes(bytes))
}

#[test]
fn movw_checked_groups_use_the_opcode_as_the_sign_bit() {
    for group in 0..3 {
        let shift = group * 16;
        let bound = 1i64 << (shift + 16);
        let kind = R_AARCH64_AUTH_MOVW_GOTOFF_G0 + group * 2;
        for value in [-bound, -60_000, -1, 0, 60_000, bound - 1] {
            let word = instruction(kind, value as u64, 0).unwrap();
            let immediate = (word >> 5) & 0xffff;
            let expected = if value < 0 { !value } else { value };
            assert_eq!(immediate, ((expected >> shift) & 0xffff) as u32);
            assert_eq!(word & (1 << 30) != 0, value >= 0);
            assert_eq!(word & 31, 31);
        }
        assert!(instruction(kind, bound as u64, 0).is_err());
        assert!(instruction(kind, (-bound - 1) as u64, 0).is_err());
    }
}

#[test]
fn movw_nc_keeps_opcode_and_g3_selects_movn_or_movz_without_overflow() {
    for group in 0..3 {
        let word = instruction(R_AARCH64_AUTH_MOVW_GOTOFF_G0 + group * 2 + 1, u64::MAX, 0).unwrap();
        assert_eq!(word & (1 << 30), 1 << 30);
        assert_eq!((word >> 5) & 0xffff, 0xffff);
    }
    for value in [i64::MIN, -1, 0, i64::MAX] {
        let word = instruction(R_AARCH64_AUTH_MOVW_GOTOFF_G3, value as u64, 0).unwrap();
        assert_eq!(word & (1 << 30) != 0, value >= 0);
        let expected = if value < 0 { !value } else { value };
        assert_eq!((word >> 5) & 0xffff, (expected >> 48) as u32);
    }
}

#[test]
fn offset_forms_check_alignment_and_the_correct_base() {
    assert_eq!(
        (instruction(R_AARCH64_AUTH_LD64_GOTOFF_LO15, 0x1818, 0x1800).unwrap() >> 10) & 0xfff,
        3
    );
    assert_eq!(
        (instruction(R_AARCH64_AUTH_LD64_GOTPAGE_LO15, 0x1818, 0x1800).unwrap() >> 10) & 0xfff,
        0x103
    );
    for kind in [
        R_AARCH64_AUTH_LD64_GOTOFF_LO15,
        R_AARCH64_AUTH_LD64_GOTPAGE_LO15,
    ] {
        assert!(instruction(kind, 7, 0).is_err());
        assert!(instruction(kind, 32768, 0).is_err());
        assert!(instruction(kind, 32760, 0).is_ok());
    }
    for kind in [
        R_AARCH64_AUTH_GOT_ADR_PREL_LO21,
        R_AARCH64_AUTH_GOT_LD_PREL19,
    ] {
        assert!(instruction(kind, 1 << 20, 0).is_err());
        assert!(instruction(kind, (-(1i64 << 20)) as u64, 0).is_ok());
    }
    assert!(instruction(R_AARCH64_AUTH_GOT_LD_PREL19, 3, 0).is_err());
}

#[test]
fn abs64_and_tls_call_keep_schema_and_authentication_instruction() {
    let mut schema = 0xefff_beef_dead_beefu64.to_le_bytes();
    let original = schema;
    apply(&mut schema, 0, R_AARCH64_AUTH_ABS64, 0, 0, 0).unwrap();
    assert_eq!(schema, original);
    assert!(apply(&mut schema, 1, R_AARCH64_AUTH_ABS64, 0, 0, 0).is_err());
    let mut call = 0xd73f_0820u32.to_le_bytes();
    let original = call;
    apply(&mut call, 0, R_AARCH64_AUTH_TLSDESC_CALL, 0, 0, 0).unwrap();
    assert_eq!(call, original);
    assert!(apply(&mut call, usize::MAX, R_AARCH64_AUTH_TLSDESC_CALL, 0, 0, 0).is_err());
}
