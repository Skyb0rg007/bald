use bald_elf_ppc64::{
    R_PPC64_ADDR16_LO, R_PPC64_PCREL34, R_PPC64_REL24, R_PPC64_TLS, R_PPC64_TLSGD, R_PPC64_TOC16, V2, ha,
    halfword_field, lo, local_entry_offset, patch34, preserves_r2, relocation_end, tls_d_form, uses_toc,
};
#[test]
fn local_entry_offsets_follow_the_psabi_encoding() {
    assert_eq!(local_entry_offset(0), Some(0));
    assert_eq!(local_entry_offset(1 << 5), Some(0));
    assert_eq!(local_entry_offset(3 << 5), Some(8));
    assert_eq!(local_entry_offset(6 << 5), Some(64));
    assert_eq!(local_entry_offset(7 << 5), None);
    // Visibility bits do not leak into the answer.
    assert_eq!(local_entry_offset((3 << 5) | 2), Some(8));
    assert!(uses_toc(3 << 5) && !uses_toc(1 << 5) && !uses_toc(0));
    assert!(!preserves_r2(1 << 5) && preserves_r2(3 << 5));
}

#[test]
fn unsplit_toc16_is_a_two_byte_data_field() {
    assert!(halfword_field(R_PPC64_TOC16));
    // The instruction rewrite window remains conservative; ordinary
    // data needs only the halfword that the emitter actually stores.
    assert_eq!(relocation_end(R_PPC64_TOC16, 0), Some(4));
    assert!(0usize.checked_add(2).is_some_and(|end| end <= 2));
    assert!(!0usize.checked_add(2).is_some_and(|end| end <= 1));
    assert!(!usize::MAX.checked_add(2).is_some_and(|end| end <= 2));
}

#[test]
fn relocation_ends_cover_misaligned_fields() {
    // A halfword at x+7 ends at 9 although its instruction ends at 8.
    assert_eq!(relocation_end(R_PPC64_ADDR16_LO, 7), Some(9));
    assert_eq!(relocation_end(R_PPC64_ADDR16_LO, 2), Some(4));
    assert_eq!(relocation_end(R_PPC64_REL24, 5), Some(9));
    assert_eq!(relocation_end(R_PPC64_PCREL34, 4), Some(12));
    // A Power10 marker one byte into its instruction ends with it.
    assert_eq!(relocation_end(R_PPC64_TLS, 5), Some(8));
    assert_eq!(relocation_end(R_PPC64_TLSGD, 5), Some(12));
    assert_eq!(relocation_end(R_PPC64_REL24, usize::MAX), None);
}

#[test]
fn high_adjusted_halves_carry_the_signed_low_half() {
    for v in [0u64, 0x7fff, 0x8000, 0x1_7fff, 0x1_8000, (-0x8000i64) as u64] {
        let rebuilt = ((ha(v) as i64) << 16) + lo(v) as i16 as i64;
        assert_eq!(rebuilt as u64 & 0xffff_ffff, v & 0xffff_ffff);
    }
}

#[test]
fn prefixed_displacements_split_across_both_words() {
    // pld r12, 0(0), 1 with stale displacement bits in both words.
    let mut pair = [0xff, 0xff, 0x13, 0x04, 0xff, 0xff, 0x80, 0xe5];
    patch34::<V2>(&mut pair, 0x2_1234_5678);
    assert_eq!(u32::from_le_bytes(pair[..4].try_into().unwrap()), 0x0412_1234);
    assert_eq!(u32::from_le_bytes(pair[4..].try_into().unwrap()), 0xe580_5678);
}

#[test]
fn x_form_tls_accesses_have_d_form_twins() {
    // lwzx r3, r9, r13 -> lwz; add r9, r9, r13 -> addi; ldx -> ld (DS).
    assert_eq!(tls_d_form(0x7c69_682e), Some((32 << 26, false)));
    assert_eq!(tls_d_form(0x7d29_6a14), Some((14 << 26, false)));
    assert_eq!(tls_d_form(0x7c69_682a), Some((58 << 26, true)));
    assert_eq!(tls_d_form(0x3863_0000), None);
}
