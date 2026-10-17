//! The environment read by each relocation form, including loader side writes.
use bald_pe_write_reloc::RelocInput;
use bald_relink_reuse::Key;

pub fn append(key: &mut Key, input: RelocInput) {
    let (machine, kind) = (input.machine, input.rtype);
    key.word(machine as u64);
    key.word(kind as u64);
    key.word(u64::from(input.target_absolute));
    if kind == 0 {
        return;
    }
    // Number and offset forms consume section-relative coordinates, not VA/RVA.
    if !input.target_absolute {
        match (machine, kind) {
            (0x8664 | 0x14c, 10) | (0xaa64, 13) => {
                key.optional(input.target_section_number.map(u64::from));
                return;
            }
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
