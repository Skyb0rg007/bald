use bald_elf_types::{
    R_AARCH64_ADR_GOT_PAGE, R_AARCH64_GOT_LD_PREL19, R_AARCH64_LD64_GOT_LO12_NC,
    R_AARCH64_LD64_GOTPAGE_LO15, R_AARCH64_TLSDESC_ADD_LO12, R_AARCH64_TLSDESC_ADR_PAGE21,
    R_AARCH64_TLSDESC_LD64_LO12, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21,
    R_AARCH64_TLSIE_LD_GOTTPREL_PREL19, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC,
    R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC, R_AARCH64_TLSIE_MOVW_GOTTPREL_G1,
};
use bald_output_apply_aarch64::{ApplyInput, apply};

fn input(rtype: u32, addend: i64) -> ApplyInput {
    ApplyInput {
        offset: 0,
        rtype,
        symbol: 0x7000,
        addend,
        place: 0x1000,
        thread_pointer: 0,
        shared: true,
        got_slot: Some(0x1ff8),
        got_addr: 0x1000,
        prel_unsigned: false,
    }
}

fn run(at: ApplyInput, instruction: u32) -> anyhow::Result<u32> {
    let mut bytes = instruction.to_le_bytes();
    apply::<false>(&mut bytes, at, &|s| anyhow::anyhow!(s.to_owned()))?;
    Ok(u32::from_le_bytes(bytes))
}

#[test]
fn got_pages_include_addends_before_rounding() {
    for rtype in [
        R_AARCH64_ADR_GOT_PAGE,
        R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21,
        R_AARCH64_TLSDESC_ADR_PAGE21,
    ] {
        assert_eq!(run(input(rtype, 0), 0x9000_0003).unwrap(), 0x9000_0003);
        assert_eq!(run(input(rtype, 8), 0x9000_0003).unwrap(), 0xb000_0003);
        assert_eq!(run(input(rtype, -4096), 0x9000_0003).unwrap(), 0xf0ff_ffe3);
        // The slot is in range, but the slot plus addend is not.
        assert!(run(input(rtype, 1 << 32), 0x9000_0003).is_err());
    }
}

#[test]
fn got_loads_use_adjusted_slot_and_reject_misalignment() {
    for rtype in [
        R_AARCH64_LD64_GOT_LO12_NC,
        R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC,
        R_AARCH64_TLSDESC_LD64_LO12,
    ] {
        for (addend, immediate) in [(0, 511), (8, 0), (-8, 510)] {
            let at = input(rtype, addend);
            // Keep the load's registers and replace a stale immediate.
            assert_eq!(
                run(at, 0xf97f_ff83).unwrap(),
                0xf940_0383 | immediate << 10,
                "{rtype} {addend}"
            );
        }
        let mut bytes = 0xf940_0003u32.to_le_bytes();
        let original = bytes;
        let result = apply::<false>(&mut bytes, input(rtype, 1), &|s| {
            anyhow::anyhow!(s.to_owned())
        });
        assert!(result.unwrap_err().to_string().contains("aligned"));
        assert_eq!(bytes, original);
    }
}

#[test]
fn got_literals_and_offsets_include_addends() {
    for rtype in [R_AARCH64_GOT_LD_PREL19, R_AARCH64_TLSIE_LD_GOTTPREL_PREL19] {
        assert_eq!(run(input(rtype, 8), 0x5800_0003).unwrap(), 0x5800_8003);
        assert_eq!(run(input(rtype, -8), 0x5800_0003).unwrap(), 0x5800_7f83);
        assert!(run(input(rtype, 1), 0x5800_0003).is_err());
    }
    assert_eq!(
        run(input(R_AARCH64_LD64_GOTPAGE_LO15, 8), 0xf940_0003).unwrap(),
        0xf948_0003
    );
    assert!(run(input(R_AARCH64_LD64_GOTPAGE_LO15, 0x7008), 0xf940_0003).is_err());
    assert_eq!(
        run(
            input(R_AARCH64_TLSIE_MOVW_GOTTPREL_G1, 0x1_0000),
            0xd2a0_0003
        )
        .unwrap(),
        0xd2a0_0023
    );
    assert_eq!(
        run(input(R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC, 8), 0xf280_0003).unwrap(),
        0xf282_0003
    );
    assert_eq!(
        run(input(R_AARCH64_TLSDESC_ADD_LO12, 8), 0x9100_0003).unwrap(),
        0x9100_0003
    );
    assert_eq!(
        run(input(R_AARCH64_TLSDESC_ADD_LO12, -8), 0x9100_0003).unwrap(),
        0x913f_c003
    );
}

#[test]
fn executable_tls_got_addends_are_refused_before_any_instruction_is_written() {
    for rtype in [
        R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21,
        R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC,
        R_AARCH64_TLSDESC_ADR_PAGE21,
        R_AARCH64_TLSDESC_LD64_LO12,
    ] {
        let mut at = input(rtype, 8);
        at.shared = false;
        let mut bytes = 0x90000000u32.to_le_bytes();
        let before = bytes;
        let error = apply::<false>(&mut bytes, at, &|s| anyhow::anyhow!(s.to_owned())).unwrap_err();
        assert!(error.to_string().contains("symbol plus addend"));
        assert_eq!(bytes, before);
    }
}
