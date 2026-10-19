//! The environment read by each relocation form, including loader side writes.
use bald_pe_write_reloc::RelocInput;
use bald_relink_reuse::Key;

pub fn relative(input: RelocInput) -> bool {
    !input.target_absolute
        && matches!(
            (input.machine, input.rtype),
            (0x8664, 4..=9) | (0x14c, 20) | (0xaa64, 3 | 5 | 15..=17)
        )
}

/// Forms whose absolute-symbol arithmetic deliberately truncates to 32 bits.
/// ARM instruction forms retain their separate alignment, range and MOVZ proofs.
pub fn absolute_u32(input: RelocInput) -> Option<u32> {
    if !input.target_absolute {
        return None;
    }
    let rva = input.target_rva.wrapping_sub(input.image_base);
    match (input.machine, input.rtype) {
        (0x8664, 3) | (0x14c, 7) | (0xaa64, 2) => Some(rva as u32),
        (0x8664, 4..=9) | (0x14c, 20) => {
            let extra = if input.machine == 0x8664 {
                u64::from(input.rtype - 4)
            } else {
                0
            };
            // Keep malformed sites on the original path: debug overflow in
            // the applier's next-PC calculation must not be hidden by reuse.
            input.site_rva.checked_add(4 + extra)?;
            // The kind and original field already prove the fixed PC bias
            // and implicit addend. Only this wrapping difference can vary.
            Some(rva.wrapping_sub(input.site_rva) as u32)
        }
        _ => None,
    }
}

pub fn append(key: &mut Key, input: RelocInput, source: &[u8]) {
    let (machine, kind) = (input.machine, input.rtype);
    key.word(machine as u64);
    key.word(kind as u64);
    key.word(u64::from(input.target_absolute));
    if kind == 0 {
        return;
    }
    if !input.target_absolute && matches!((machine, kind), (0x8664, 3) | (0x14c, 7) | (0xaa64, 2)) {
        // RVAs consume only the target RVA. Keep this frequent form out of
        // the instruction and relative-displacement classifiers below.
        key.word(input.target_rva);
        return;
    }
    if machine == 0xaa64 {
        if matches!(kind, 6 | 7) {
            key.word(input.target_rva & 0xfff);
            return;
        }
        if !input.target_absolute {
            if kind == 4 {
                let instruction = u32::from_le_bytes(source[..4].try_into().unwrap());
                let addend = bald_aarch64_encoding::adr_immediate(instruction);
                let pages = ((i128::from(input.target_rva) + i128::from(addend)) >> 12)
                    - (i128::from(input.site_rva) >> 12);
                key.word(pages as i64 as u64);
                return;
            }
            if matches!(kind, 9 | 11) {
                key.optional(input.target_section_offset.map(|offset| offset & 0xfff));
                return;
            }
            if kind == 10 {
                let instruction = u32::from_le_bytes(source[..4].try_into().unwrap());
                let addend = u128::from((instruction >> 10) & 0xfff);
                key.optional(
                    input
                        .target_section_offset
                        .map(|offset| ((u128::from(offset) + addend) >> 12) as u64),
                );
                return;
            }
        }
    }
    if let Some(value) = absolute_u32(input) {
        key.word(u64::from(value));
        return;
    }
    if relative(input) {
        let effective = if machine == 0xaa64
            && let Some(bits) = bald_pe_write_reloc::arm64_branch_bits(kind)
        {
            let instruction = u32::from_le_bytes(source[..4].try_into().unwrap());
            input
                .target_rva
                .wrapping_add_signed(bald_pe_write_reloc::arm64_branch_addend(instruction, bits))
        } else {
            input.target_rva
        };
        // Full signed precision preserves range failures. ARM branches wrap
        // the implicit addend into the target before subtracting the site.
        let delta = i128::from(effective) - i128::from(input.site_rva);
        key.word(delta as u64);
        key.word((delta >> 64) as u64);
        return;
    }
    // SECTION also accepts absolute/header symbols, using the section-count sentinel.
    if matches!((machine, kind), (0x8664 | 0x14c, 10) | (0xaa64, 13)) {
        key.optional(input.target_section_number.map(u64::from));
        return;
    }
    // Offset forms consume section-relative coordinates, not VA/RVA.
    if !input.target_absolute {
        match (machine, kind) {
            (0x8664 | 0x14c, 11) | (0xaa64, 8..=11) => {
                key.optional(input.target_section_offset);
                return;
            }
            _ => {}
        }
    }
    key.word(input.target_rva);
    let relative = matches!((machine, kind),
        (0x8664, 4..=9) | (0x14c, 20) | (0xaa64, 3..=5 | 12 | 15..=17));
    let rva = matches!((machine, kind), (0x8664, 3) | (0x14c, 7) | (0xaa64, 2));
    let address = matches!(
        (machine, kind),
        (0x8664, 1 | 2) | (0x14c, 6) | (0xaa64, 1 | 14)
    );
    if relative || address && !input.target_absolute {
        // Absolute image addresses emit loader records at this site too.
        key.word(input.site_rva);
    }
    if input.target_absolute && (relative || rva) || !input.target_absolute && address {
        key.word(input.image_base);
    }
}
