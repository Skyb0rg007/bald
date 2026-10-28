use bald_elf_abi::Sym;
use bald_elf_types::Arch;

#[test]
fn authenticated_resolvers_follow_ordinary_relocations_in_both_byte_orders() {
    for arch in [Arch::Aarch64, Arch::Aarch64Be, Arch::X86_64] {
        for lld in [false, true] {
            for combine in [false, true] {
                let relative = bald_elf_arch_dynamic::r_relative(arch);
                let irelative = bald_elf_arch_dynamic::r_irelative(arch);
                let kinds = [1044, relative, irelative, 257];
                let mut bytes = Vec::new();
                for (index, kind) in kinds.into_iter().enumerate() {
                    for word in [index as u64 * 8, u64::from(kind), 0] {
                        bytes.extend(if arch.big_endian() {
                            word.to_be_bytes()
                        } else {
                            word.to_le_bytes()
                        });
                    }
                }
                bald_output_reloc_order::sort(&mut bytes, arch, &[] as &[Sym], lld, combine);
                let ordered: Vec<u32> = bytes
                    .as_chunks::<24>()
                    .0
                    .iter()
                    .map(|record| {
                        let word = record[8..16].try_into().unwrap();
                        if arch.big_endian() {
                            u64::from_be_bytes(word) as u32
                        } else {
                            u64::from_le_bytes(word) as u32
                        }
                    })
                    .collect();
                // Stable category sorting and LLD symbol/offset ordering agree here.
                assert_eq!(ordered[0], relative);
                if arch.is_aarch64() {
                    assert_eq!(ordered[1], 257);
                    assert_eq!(ordered[2..], [1044, irelative]);
                } else {
                    assert_eq!(ordered[1..], [1044, 257, irelative]);
                }
            }
        }
    }
}
