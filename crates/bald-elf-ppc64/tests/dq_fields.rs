use bald_elf_ppc64::field::{read32, write_ds, write32};
use bald_elf_ppc64::{Abi, V1, V2};

fn check<A: Abi>(offset: usize) {
    for word in [
        (61 << 26) | 9,
        (61 << 26) | 13,
        (56 << 26) | 3,
        (58 << 26) | 2,
    ] {
        let mut bytes = [0u8; 4];
        write32::<A>(&mut bytes, 0, word);
        write_ds::<A>(&mut bytes, offset, 0x1230);
        assert_eq!(read32::<A>(&bytes, 0), word | 0x1230);
    }
}
#[test]
fn dq_preserves_vector_register_and_store_opcode_in_both_byte_orders() {
    check::<V1>(2);
    check::<V2>(0);
}

#[test]
fn short_data_fields_remain_ds_form() {
    let mut bytes = [2, 0];
    write_ds::<V2>(&mut bytes, 0, 0x1230);
    assert_eq!(bytes, [0x32, 0x12]);
}
