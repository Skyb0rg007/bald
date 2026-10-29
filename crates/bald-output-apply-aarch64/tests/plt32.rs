use bald_elf_types::R_AARCH64_PLT32;
use bald_output_apply_aarch64::{ApplyInput, apply, apply_with_mode};

#[test]
fn plt32_is_signed() {
    {
        for displacement in [
            i32::MIN as i64 - 1,
            i32::MIN as i64,
            -1,
            0,
            i32::MAX as i64,
            i32::MAX as i64 + 1,
        ] {
            let input = ApplyInput {
                offset: 0,
                rtype: R_AARCH64_PLT32,
                symbol: displacement + 0x1000,
                addend: 0,
                place: 0x1000,
                thread_pointer: 0,
                shared: false,
                got_slot: None,
                got_addr: 0,
            };
            let mut le = [0u8; 4];
            let mut be = [0u8; 4];
            let err = |message: &str| anyhow::anyhow!("{message}");
            let valid = i32::try_from(displacement).is_ok();
            for lld in [false, true] {
                assert_eq!(
                    apply_with_mode::<false>(&mut le, input, lld, &err).is_ok(),
                    valid
                );
                assert_eq!(
                    apply_with_mode::<true>(&mut be, input, lld, &err).is_ok(),
                    valid
                );
            }
            assert_eq!(apply::<false>(&mut le, input, &err).is_ok(), valid);
            assert_eq!(apply::<true>(&mut be, input, &err).is_ok(), valid);
            if valid {
                assert_eq!(i32::from_le_bytes(le) as i64, displacement);
                assert_eq!(i32::from_be_bytes(be) as i64, displacement);
            }
        }
    }
}
