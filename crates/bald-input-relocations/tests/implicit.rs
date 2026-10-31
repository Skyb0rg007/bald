use bald_elf_abi::Shdr;
use bald_input_storage::LinkStorage;

fn decode(
    machine: u16,
    kind: u32,
    field: &[u8],
    big: bool,
    offset: u64,
    symbols: u32,
) -> anyhow::Result<i64> {
    let storage = LinkStorage::new();
    storage.validate_lld_inputs(true);
    let mut data = vec![0; 64];
    data[18..20].copy_from_slice(&machine.to_le_bytes());
    data[14] = if big { 2 } else { 0 };
    data[32..40].copy_from_slice(&offset.to_le_bytes());
    data[40..48].copy_from_slice(&((1u64 << 32) | u64::from(kind)).to_le_bytes());
    data[48..48 + field.len()].copy_from_slice(field);
    let mut headers: [Shdr; 4] = bytemuck::Zeroable::zeroed();
    headers[1].sh_type = bald_elf_types::SHT_SYMTAB;
    headers[2].sh_type = bald_elf_types::SHT_PROGBITS;
    headers[2].sh_offset = 48;
    headers[2].sh_size = field.len() as u64;
    headers[3].sh_type = bald_elf_types::SHT_REL;
    headers[3].sh_offset = 32;
    headers[3].sh_size = 16;
    headers[3].sh_entsize = 16;
    headers[3].sh_info = 2;
    headers[3].sh_link = 1;
    let parsed = bald_input_relocations::parse_with_mode(
        &storage,
        "test",
        &data,
        &headers,
        (symbols as usize, Some(&headers[1])),
        1,
        true,
    )?;
    Ok(parsed.relas.get(2).at(0).r_addend)
}
#[test]
fn fields_follow_machine_width_sign_and_byte_order() {
    for (machine, kind, bytes, big, expected) in [
        (62, 2, (-4i32).to_le_bytes().to_vec(), false, -4),
        (183, 258, (-4i32).to_be_bytes().to_vec(), true, -4),
        (183, 283, 0x97ffffffu32.to_le_bytes().to_vec(), true, -4),
        (183, 286, 0xf97ffc00u32.to_le_bytes().to_vec(), false, -8),
        (243, 2, (-9i64).to_le_bytes().to_vec(), false, -9),
        (21, 38, (-9i64).to_be_bytes().to_vec(), true, -9),
        (22, 17, (-3i16).to_be_bytes().to_vec(), true, -6),
        (43, 32, (-9i64).to_be_bytes().to_vec(), true, -9),
        (258, 1, (-4i32).to_le_bytes().to_vec(), false, -4),
    ] {
        assert_eq!(decode(machine, kind, &bytes, big, 0, 2).unwrap(), expected);
        assert!(decode(machine, kind, &bytes, big, 1, 2).is_err());
        assert!(decode(machine, kind, &bytes, big, 0, 1).is_err());
    }
}
