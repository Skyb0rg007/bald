use bald_elf_types::Arch;
use bald_output_reloc_order::sort;

#[test]
fn signing_resolvers_follow_the_slots_they_can_read_for_both_data_orders() {
    for arch in [Arch::Aarch64, Arch::Aarch64Be] {
        let mut bytes = Vec::new();
        // Put resolver records first, out of address order. RELATIVE must
        // still be the prefix used by DT_RELACOUNT; both signing resolvers
        // must follow ordinary and authenticated symbol relocations.
        for (index, kind) in [1044u32, 1042, 1027, 1041, 1032, 257].iter().enumerate() {
            for value in [0x1000 + index as u64 * 8, u64::from(*kind), 0] {
                bytes.extend_from_slice(&value.to_le_bytes());
            }
        }
        sort(&mut bytes, arch, &[], true, true);
        let kinds: Vec<_> = bytes
            .as_chunks::<24>()
            .0
            .iter()
            .map(|row| u64::from_le_bytes(row[8..16].try_into().unwrap()) as u32)
            .collect();
        assert_eq!(kinds, [1027, 1042, 1041, 257, 1044, 1032]);
    }
}
