//! Fields recorded from GNU as/ld 2.44, including unsigned high chunks,
//! signed-low carries, wraparound, byte order, and instruction bounds.
use bald_elf_ppc64::{
    Abi, R_PPC64_ADDR16_HIGHER34, R_PPC64_ADDR16_HIGHERA34, R_PPC64_ADDR16_HIGHEST34, R_PPC64_ADDR16_HIGHESTA34,
    R_PPC64_D34, R_PPC64_D34_HA30, R_PPC64_D34_HI30, R_PPC64_D34_LO, R_PPC64_REL16DX_HA, V2, V2Be, field34,
    halfword_field, patch34, reloc_width, relocation_end,
};

fn prefixed<A: Abi>(kind: u32, value: u64) -> u64 {
    let mut bytes = [0u8; 8];
    A::put32(&mut bytes, 0x0600_0000);
    A::put32(&mut bytes[4..], 0x3860_0000);
    patch34::<A>(&mut bytes, field34(kind, value));
    let high = A::get32(&bytes);
    let low = A::get32(&bytes[4..]);
    assert_eq!(high & !0x3ffff, 0x0600_0000);
    assert_eq!(low & !0xffff, 0x3860_0000);
    (u64::from(high & 0x3ffff) << 16) | u64::from(low & 0xffff)
}
#[test]
fn gnu_244_absolute_34bit_field_matrix() {
    let kinds = [
        R_PPC64_D34_LO,
        R_PPC64_D34_HI30,
        R_PPC64_D34_HA30,
        R_PPC64_ADDR16_HIGHER34,
        R_PPC64_ADDR16_HIGHERA34,
        R_PPC64_ADDR16_HIGHEST34,
        R_PPC64_ADDR16_HIGHESTA34,
    ];
    let cases = [
        (0x0u64, [0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0]),
        (0x1ffffffffu64, [0x1ffffffff, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0]),
        (0x200000000u64, [0x200000000, 0x0, 0x1, 0x0, 0x1, 0x0, 0x0]),
        (0x3ffffffffu64, [0x3ffffffff, 0x0, 0x1, 0x0, 0x1, 0x0, 0x0]),
        (0x123456789abcdefu64, [0x389abcdef, 0x48d159, 0x48d15a, 0xd159, 0xd15a, 0x48, 0x48]),
        (0x8000000000000000u64, [0x0, 0x20000000, 0x20000000, 0x0, 0x0, 0x2000, 0x2000]),
        (0xffffffffffffffffu64, [0x3ffffffff, 0x3fffffff, 0x0, 0xffff, 0x0, 0x3fff, 0x0]),
    ];
    for (value, expected) in cases {
        for (index, kind) in kinds.into_iter().enumerate() {
            if index < 3 {
                assert_eq!(prefixed::<V2>(kind, value), expected[index]);
                assert_eq!(prefixed::<V2Be>(kind, value), expected[index]);
            } else {
                assert_eq!(field34(kind, value) as u16, u16::try_from(expected[index]).unwrap());
            }
        }
    }
}
#[test]
fn extended_forms_protect_their_whole_written_fields() {
    assert_eq!(reloc_width(R_PPC64_D34), 8);
    assert_eq!(relocation_end(R_PPC64_D34, 7), Some(15));
    assert!(!halfword_field(R_PPC64_REL16DX_HA));
    assert_eq!(relocation_end(R_PPC64_REL16DX_HA, 7), Some(11));
    assert!(halfword_field(R_PPC64_ADDR16_HIGHER34));
    assert_eq!(relocation_end(R_PPC64_ADDR16_HIGHER34, 7), Some(9));
}
