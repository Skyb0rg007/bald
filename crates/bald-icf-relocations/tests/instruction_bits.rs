use bald_elf_ppc64::{R_PPC64_DTPREL34, R_PPC64_PCREL34, R_PPC64_TPREL34};
use bald_elf_sparc64::{
    R_SPARC_GOTDATA_OP, R_SPARC_TLS_GD_ADD, R_SPARC_TLS_GD_LO10, R_SPARC_TLS_LDM_ADD,
};
use bald_elf_types::{
    Arch, R_AARCH64_MOVW_PREL_G0, R_AARCH64_MOVW_PREL_G0_NC, R_AARCH64_MOVW_PREL_G1_NC,
    R_AARCH64_MOVW_PREL_G2_NC, R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC,
    R_AARCH64_TLSLD_MOVW_DTPREL_G0_NC, R_AARCH64_TLSLD_MOVW_DTPREL_G1_NC,
    R_AARCH64_TLSLE_MOVW_TPREL_G0, R_AARCH64_TLSLE_MOVW_TPREL_G0_NC,
    R_AARCH64_TLSLE_MOVW_TPREL_G1_NC,
};
use bald_icf_relocations::{field, preserved};

#[test]
fn unchecked_movw_compares_opcodes_but_ignores_replaced_immediates() {
    for kind in [
        R_AARCH64_MOVW_PREL_G0_NC,
        R_AARCH64_MOVW_PREL_G1_NC,
        R_AARCH64_MOVW_PREL_G2_NC,
        R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC,
        R_AARCH64_TLSLD_MOVW_DTPREL_G0_NC,
        R_AARCH64_TLSLD_MOVW_DTPREL_G1_NC,
        R_AARCH64_TLSLE_MOVW_TPREL_G0_NC,
        R_AARCH64_TLSLE_MOVW_TPREL_G1_NC,
    ] {
        for arch in [Arch::Aarch64, Arch::Aarch64Be] {
            let normalized = |word: u32| preserved(arch, kind, &word.to_le_bytes(), 0);
            assert_ne!(normalized(0xd280_0000), normalized(0x9280_0000));
            assert_ne!(normalized(0xd280_0000), normalized(0xf280_0000));
            assert_eq!(normalized(0xd280_0000), normalized(0xd29f_ffe0));
        }
    }
    // Checked signed forms deliberately choose MOVZ/MOVN from the value.
    for kind in [R_AARCH64_MOVW_PREL_G0, R_AARCH64_TLSLE_MOVW_TPREL_G0] {
        let normalized = |word: u32| preserved(Arch::Aarch64, kind, &word.to_le_bytes(), 0);
        assert_eq!(normalized(0xd280_0000), normalized(0x9280_0000));
    }
}

#[test]
fn prefixed_masks_follow_instruction_word_order() {
    for arch in [Arch::Ppc64, Arch::Ppc64Be, Arch::Ppc64V1] {
        for kind in [R_PPC64_PCREL34, R_PPC64_TPREL34, R_PPC64_DTPREL34] {
            let normalized = |prefix: u32, suffix: u32| {
                let mut bytes = Vec::new();
                for word in [prefix, suffix] {
                    bytes.extend_from_slice(&if arch.big_endian() {
                        word.to_be_bytes()
                    } else {
                        word.to_le_bytes()
                    });
                }
                preserved(arch, kind, &bytes, 0)
            };
            assert_eq!(
                normalized(0x0600_0000, 0x3864_0000),
                normalized(0x0603_ffff, 0x3864_ffff)
            );
            assert_ne!(
                normalized(0x0600_0000, 0x3864_0000),
                normalized(0x0600_0000, 0x3865_0000)
            );
        }
    }
}

#[test]
fn sparc_markers_keep_their_instruction_and_tls_fields_keep_registers() {
    for kind in [R_SPARC_GOTDATA_OP, R_SPARC_TLS_GD_ADD, R_SPARC_TLS_LDM_ADD] {
        assert_eq!(field(Arch::Sparc64, kind).0, 0);
    }
    let normalized =
        |word: u32| preserved(Arch::Sparc64, R_SPARC_TLS_GD_LO10, &word.to_be_bytes(), 0);
    assert_eq!(normalized(0x9000_2000), normalized(0x9000_23ff));
    assert_ne!(normalized(0x9000_2000), normalized(0x9200_2000));
}
