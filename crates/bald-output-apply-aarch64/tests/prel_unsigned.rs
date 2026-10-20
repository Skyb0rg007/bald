use bald_elf_types::{R_AARCH64_PREL16, R_AARCH64_PREL32};
use bald_output_apply_aarch64::{ApplyInput, apply};

#[test]
fn lld_prel_fields_accept_the_full_abi_signed_or_unsigned_range() {
    for (rtype, width, bits) in [(R_AARCH64_PREL16, 2, 16), (R_AARCH64_PREL32, 4, 32)] {
        let bound = 1i64 << (bits - 1);
        for value in [
            -bound - 1,
            -bound,
            -1,
            0,
            bound - 1,
            bound,
            2 * bound - 1,
            2 * bound,
        ] {
            let at = ApplyInput {
                prel_unsigned: true,
                offset: 0,
                rtype,
                symbol: value,
                addend: 0,
                place: 0,
                thread_pointer: 0,
                shared: false,
                got_slot: None,
                got_addr: 0,
            };
            let mut bytes = [0; 8];
            let result =
                apply::<false>(&mut bytes[..width], at, &|s| anyhow::anyhow!(s.to_owned()));
            assert_eq!(result.is_ok(), (-bound..2 * bound).contains(&value));
        }
    }
}
