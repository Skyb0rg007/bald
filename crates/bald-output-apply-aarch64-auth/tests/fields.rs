use bald_output_apply_aarch64::ApplyInput;
use bald_output_apply_aarch64_auth::apply;
fn input(rtype: u32, slot: u64) -> ApplyInput {
    ApplyInput {
        offset: 0,
        rtype,
        symbol: 0xdeadbeef,
        addend: 0,
        place: 0x10000,
        thread_pointer: 16,
        shared: false,
        got_slot: Some(slot),
        got_addr: 0x20000,
    }
}
fn encode(rtype: u32, opcode: u32, slot: u64) -> u32 {
    let mut bytes = opcode.to_le_bytes();
    apply::<false>(&mut bytes, input(rtype, slot), &|s| {
        anyhow::anyhow!(s.to_owned())
    })
    .unwrap();
    u32::from_le_bytes(bytes)
}
#[test]
fn authenticated_address_forms_encode_the_slot_not_the_symbol() {
    let slot = 0x20378;
    assert_eq!(encode(590, 0x90000003, slot), 0x90000083); // adrp x3,0x20000
    assert_eq!(encode(591, 0xf9400064, slot), 0xf941bc64); // ldr x4,[x3,#0x378]
    assert_eq!(encode(593, 0x91000063, slot), 0x910de063); // add x3,x3,#0x378
    assert_eq!(encode(592, 0xf9400064, slot), 0xf941bc64);
    assert_eq!(encode(589, 0xf9400064, slot), 0xf941bc64);
    let literal = encode(588, 0x58000004, slot);
    assert_eq!(((literal >> 5) & 0x7ffff) << 2, slot as u32 - 0x10000);
    let adr = encode(594, 0x10000003, slot);
    assert_eq!(
        ((adr >> 29) & 3) | (((adr >> 5) & 0x7ffff) << 2),
        slot as u32 - 0x10000
    );
}
#[test]
fn auth_tls_descriptors_do_not_relax_to_initial_or_local_exec() {
    assert_eq!(encode(595, 0x90000000, 0x20370), 0x90000080);
    assert_eq!(encode(596, 0xf9400010, 0x20370), 0xf941b810);
    assert_eq!(encode(597, 0x91000000, 0x20370), 0x910dc000);
    assert_eq!(encode(598, 0xd73f0a00, 0x20370), 0xd73f0a00); // blraa x16,x0
}
#[test]
fn move_wide_chunks_keep_distinct_checked_and_nc_instruction_semantics() {
    for (rtype, opcode, expected) in [
        (581, 0xd2800000, 0xd28acf00),
        (582, 0xf2800000, 0xf28acf00),
        (583, 0xd2a00000, 0xd2a24680),
        (584, 0xf2a00000, 0xf2a24680),
        (585, 0xd2c00000, 0xd2c00000),
        (586, 0xf2c00000, 0xf2c00000),
        (587, 0xd2e00000, 0xd2e00000),
    ] {
        let delta = if rtype < 583 { 0x5678 } else { 0x12345678 };
        assert_eq!(
            encode(rtype, opcode, 0x20000 + delta),
            expected,
            "{rtype} {opcode:#x}"
        );
    }
    assert_eq!(encode(581, 0xd2800000, 0x1ffff), 0x92800000); // movn x0,#0
}
#[test]
fn instructions_stay_little_endian_and_invalid_fields_fail_before_writing() {
    let mut bytes = 0xf9400064u32.to_le_bytes();
    apply::<true>(&mut bytes, input(591, 0x20378), &|s| {
        anyhow::anyhow!(s.to_owned())
    })
    .unwrap();
    assert_eq!(bytes, 0xf941bc64u32.to_le_bytes());
    for (rtype, slot) in [
        (591, 0x20379),
        (589, 0x28000),
        (588, 0x200001),
        (594, 0x200000),
    ] {
        let mut bytes = 0xf9400064u32.to_le_bytes();
        let old = bytes;
        assert!(
            apply::<false>(&mut bytes, input(rtype, slot), &|s| anyhow::anyhow!(
                s.to_owned()
            ))
            .is_err(),
            "{rtype}"
        );
        assert_eq!(bytes, old);
    }
    let mut bytes = [0; 3];
    assert!(
        apply::<false>(&mut bytes, input(590, 0x20378), &|s| anyhow::anyhow!(
            s.to_owned()
        ))
        .is_err()
    );
}
