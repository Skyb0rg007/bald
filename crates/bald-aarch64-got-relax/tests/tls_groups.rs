use bald_aarch64_got_relax::tls_ie_pair;
use bald_elf_abi::Rela;
use bald_elf_types::{R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC};
use bald_reloc_records::Relocations;

fn row(at: u64, kind: u32, symbol: u32, addend: i64) -> Rela {
    Rela {
        r_offset: at,
        r_info: u64::from(symbol) << 32 | u64::from(kind),
        r_addend: addend,
    }
}

#[test]
fn pairs_require_their_own_relocations_registers_and_complete_bytes() {
    let page = R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21;
    let load = R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC;
    for register in 0..31u32 {
        for addend in [i64::MIN, -8, 0, 8, i64::MAX] {
            let code: Vec<_> = [
                0x9000_0000 | register,
                0xf940_0000 | register << 5 | register,
                0x9000_0001,
                0xf940_0022,
            ]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
            let pair = [
                row(0, page, 7, addend),
                row(4, load, 7, addend),
                row(8, page, 7, addend),
                row(12, load, 7, addend),
            ];
            for index in 0..4 {
                assert_eq!(
                    tls_ie_pair(&Relocations::Full(&pair), index, &code),
                    index < 2
                );
            }
            for end in 0..8 {
                for index in [0, 1] {
                    assert!(!tls_ie_pair(&Relocations::Full(&pair), index, &code[..end]));
                }
            }
            for broken in [
                vec![pair[1], pair[0]],
                vec![pair[0]],
                vec![pair[1]],
                vec![pair[0], pair[2], pair[1]],
                vec![pair[0], row(4, load, 8, addend)],
                vec![pair[0], row(4, load, 7, addend.wrapping_add(1))],
            ] {
                for index in 0..broken.len() {
                    assert!(!tls_ie_pair(&Relocations::Full(&broken), index, &code));
                }
            }
        }
    }
}
