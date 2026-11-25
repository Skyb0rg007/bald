//! GNU ld's (BFD's) overflow checks on x86 PE relocation fields, which
//! lld-link and LLD's MinGW driver do not make: they truncate.

use anyhow::{Result, bail};
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, IMAGE_REL_AMD64_ADDR32, IMAGE_REL_AMD64_ADDR32NB,
    IMAGE_REL_AMD64_REL32, IMAGE_REL_AMD64_REL32_5, IMAGE_REL_I386_REL32,
};

/// A relocation GNU ld may refuse as "truncated to fit".
#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub(crate) machine: u16,
    pub(crate) rtype: u16,
    /// The field's in-place addend (BFD's B, which its check adds last).
    pub(crate) addend: i32,
    /// The target's RVA, or its value when absolute.
    pub(crate) target: u64,
    pub(crate) absolute: bool,
    /// An unresolved weak reference at its absolute fallback.
    pub(crate) undefined_weak: bool,
    pub(crate) site_rva: u64,
    pub(crate) image_base: u64,
}

/// Whether GNU ld checks `rtype`'s reach on `machine` for a target that is
/// (or is not) absolute: AMD64's RVA fields and relative displacements,
/// whose final values need checking in the AMD64 writer, and i386's DISP32.
#[inline]
pub fn checked(machine: u16, rtype: u16, absolute: bool) -> bool {
    (machine == IMAGE_FILE_MACHINE_I386 && rtype == IMAGE_REL_I386_REL32)
        || (machine == IMAGE_FILE_MACHINE_AMD64 && rtype == IMAGE_REL_AMD64_ADDR32)
        || (machine == IMAGE_FILE_MACHINE_AMD64
            && ((absolute && rtype == IMAGE_REL_AMD64_ADDR32NB)
                || (IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5).contains(&rtype)))
}

/// Apply an ordinary AMD64 REL32 field after checking its complete displacement.
/// The caller has selected GNU diagnostics and a nonabsolute AMD64 target.
/// Larger address domains and failing fields retain the full diagnostic path.
#[inline]
pub fn apply_relative(file: &mut [u8], relocation: bald_coff_types::Reloc, (target, site): (u64, u64)) -> bool {
    if !(IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5).contains(&relocation.rtype)
        || (target | site) > u64::from(u32::MAX)
    {
        return false;
    }
    let Some(field) = file.get_mut(relocation.virtual_address as usize..).and_then(<[u8]>::first_chunk_mut::<4>) else {
        return false;
    };
    let a = target as i64 - site as i64 - 4 - i64::from(relocation.rtype - IMAGE_REL_AMD64_REL32);
    let value = a + i64::from(i32::from_le_bytes(*field));
    if i32::try_from(value).is_err() {
        return false;
    }
    *field = (value as u32).to_le_bytes();
    true
}

/// BFD's name of the relocation when GNU ld refuses `field`, as
/// `_bfd_relocate_contents` checks A (the target less the place) and then
/// A + B (B the field's addend). AMD64's ADDR32NB is a bitfield: A in
/// [-2**32, 2**32), and like-signed A and B keep the sum there; its REL32
/// forms require only A + B to fit signed 32 bits. GNU lets a plain REL32
/// to an undefined weak symbol (`if (f) f();`) wrap.
///
/// i386's DISP32 lives in a 32-bit address space: A, taken modulo 2**32,
/// always fits, so a displacement may wrap around it; only adding B can
/// overflow, when A and B share a sign the sum does not.
pub(crate) fn truncated(field: Field) -> Option<String> {
    if !checked(field.machine, field.rtype, field.absolute) {
        return None;
    }
    if field.machine == IMAGE_FILE_MACHINE_I386 {
        if field.undefined_weak {
            return None;
        }
        let target = i128::from(field.target) - if field.absolute { i128::from(field.image_base) } else { 0 };
        let a = (target - i128::from(field.site_rva) - 4) as u32 as i32;
        return a.checked_add(field.addend).is_none().then(|| "DISP32".to_owned());
    }
    if field.machine == IMAGE_FILE_MACHINE_AMD64 && field.rtype == IMAGE_REL_AMD64_ADDR32 {
        let address = if field.absolute {
            i128::from(field.target as i64)
        } else {
            i128::from(field.target) + i128::from(field.image_base)
        };
        return (!(-(1i128 << 32)..(1i128 << 32)).contains(&(address + i128::from(field.addend))))
            .then(|| "IMAGE_REL_AMD64_ADDR32".to_owned());
    }
    let target = i128::from(field.target) - if field.absolute { i128::from(field.image_base) } else { 0 };
    let b = i128::from(field.addend);
    if field.rtype == IMAGE_REL_AMD64_ADDR32NB {
        let span = -(1i128 << 32)..1i128 << 32;
        let fits = span.contains(&target) && ((target < 0) != (b < 0) || span.contains(&(target + b)));
        return (!fits).then(|| "IMAGE_REL_AMD64_ADDR32NB".to_owned());
    }
    if field.undefined_weak && field.rtype == IMAGE_REL_AMD64_REL32 {
        return None;
    }
    let extra = field.rtype - IMAGE_REL_AMD64_REL32;
    let a = target - i128::from(field.site_rva) - 4 - i128::from(extra);
    if i32::try_from(a + b).is_ok() {
        return None;
    }
    Some(match extra {
        0 => "IMAGE_REL_AMD64_REL32".to_owned(),
        extra => format!("IMAGE_REL_AMD64_REL32_{extra}"),
    })
}

/// BFD's `--noinhibit-exec` undefined relocation uses its output section.
#[inline]
pub fn bind_unresolved(
    target: &mut bald_pe_write_plan::RelocTarget,
    section: (u64, bald_pe_write_types::OutputSectionId),
) -> bool {
    if !target.unresolved {
        return false;
    }
    *target =
        bald_pe_write_plan::RelocTarget { unresolved: false, absolute: false, rva: section.0, out: Some(section.1) };
    true
}

#[inline]
pub fn section_value(
    value: u64,
    image_base: u64,
    unresolved: bool,
    machine: u16,
    first: Option<&bald_pe_write_plan::OutSec>,
) -> u64 {
    if !unresolved {
        return value;
    }
    // coff-i386's undefined section number zero walks to the input's first
    // section; coff-x86_64 finds no section and subtracts zero instead.
    if machine == IMAGE_FILE_MACHINE_I386 {
        value.wrapping_sub(first.map_or(0, |section| section.rva)) as u32 as u64
    } else {
        image_base.wrapping_add(value) as u32 as u64
    }
}

/// GNU ld refuses a field out of reach (see `bald_pe_gnu_reach`), where
/// lld-link and LLD's MinGW driver truncate it.
#[expect(clippy::too_many_arguments, reason = "the diagnostic names the site, the symbol and the value")]
#[inline]
pub fn check(
    file: &[u8],
    object: &bald_coff::CoffObject<'_>,
    section: usize,
    reloc: bald_coff_types::Reloc,
    symbol: &bald_coff_types::Symbol,
    (machine, image_base): (u16, u64),
    site_rva: u64,
    target: u64,
    absolute: bool,
) -> Result<()> {
    let at = reloc.virtual_address as usize;
    let Some(&addend) = file.get(at..).and_then(<[u8]>::first_chunk::<4>) else {
        return Ok(());
    };
    // An unresolved weak reference reaches its absolute fallback (BFD's undefweak).
    let undefined_weak = absolute
        && (object.weak_fallback_index(reloc.symbol))
            .and_then(|fallback| object.symbols.get(fallback.index()))
            .is_some_and(|fallback| {
                fallback.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE && u64::from(fallback.value) == target
            });
    let Some(name) = truncated(Field {
        machine,
        rtype: reloc.rtype,
        addend: i32::from_le_bytes(addend),
        target,
        absolute,
        undefined_weak,
        site_rva,
        image_base,
    }) else {
        return Ok(());
    };
    let mut symbol_name = object.symbol_name(symbol);
    if machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 {
        symbol_name = symbol_name.strip_prefix(b"_").unwrap_or(symbol_name);
    }
    let symbol_name = String::from_utf8_lossy(symbol_name);
    let against = if undefined_weak {
        format!("undefined symbol `{symbol_name}'")
    } else if absolute {
        format!("symbol `{symbol_name}' defined in *ABS* section")
    } else if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL {
        format!("symbol `{symbol_name}'")
    } else {
        format!("`{symbol_name}'")
    };
    bail!(
        "{}:({}+{:#x}): relocation truncated to fit: {name} against {against}",
        object.name,
        String::from_utf8_lossy(object.section_name_at(section)),
        reloc.virtual_address,
    )
}

/// GNU's synthetic image-base target is absolute for SECTION and SECREL.
pub fn section_target(
    mut target: bald_pe_write_plan::RelocTarget,
    rtype: u16,
    base: u64,
) -> bald_pe_write_plan::RelocTarget {
    if matches!(rtype, 10 | 11) && !target.absolute && target.out.is_none() && target.rva == 0 {
        target.absolute = true;
        target.rva = base;
    }
    target
}

#[cfg(test)]
mod tests {
    use super::{Field, apply_relative, checked, truncated};
    use bald_coff_types::{
        IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, IMAGE_REL_AMD64_ADDR32NB, IMAGE_REL_AMD64_REL32,
        IMAGE_REL_I386_REL32,
    };

    const BASE: u64 = 0x1_4000_0000;

    #[test]
    fn ordinary_rel32_writer_checks_the_final_signed_displacement() {
        for kind in IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32 + 5 {
            for (target, site) in
                [(0x1000, 0x2000), (0x8000_1004, 0x1000), (0x8000_1005, 0x1000), (0x1000, 0x8000_1000)]
            {
                for addend in [i32::MIN, -1, 0, 1, i32::MAX] {
                    let mut bytes = addend.to_le_bytes();
                    let before = bytes;
                    let field = Field {
                        machine: IMAGE_FILE_MACHINE_AMD64,
                        rtype: kind,
                        target,
                        site_rva: site,
                        addend,
                        absolute: false,
                        undefined_weak: false,
                        image_base: BASE,
                    };
                    let applied = apply_relative(
                        &mut bytes,
                        bald_coff_types::Reloc {
                            virtual_address: 0,
                            symbol: bald_coff_types::SymbolId::from_u32(0),
                            rtype: kind,
                        },
                        (target, site),
                    );
                    let expected =
                        target as i64 - site as i64 - 4 - i64::from(kind - IMAGE_REL_AMD64_REL32) + i64::from(addend);
                    assert_eq!(applied, i32::try_from(expected).is_ok());
                    assert_eq!(truncated(field).is_none(), i32::try_from(expected).is_ok());
                    if applied {
                        assert_eq!(i32::from_le_bytes(bytes) as i64, expected);
                    } else {
                        assert_eq!(bytes, before);
                    }
                }
            }
        }
        let mut bytes = [0; 4];
        let relocation = bald_coff_types::Reloc {
            virtual_address: 0,
            symbol: bald_coff_types::SymbolId::from_u32(0),
            rtype: IMAGE_REL_AMD64_REL32,
        };
        assert!(!apply_relative(&mut bytes, relocation, (1 << 32, 0)));
        assert!(!apply_relative(&mut bytes[..3], relocation, (0, 0)));
        assert_eq!(bytes, [0; 4]);
    }

    fn amd64(rtype: u16, target: u64, addend: i32, undefined_weak: bool) -> Option<String> {
        truncated(Field {
            machine: IMAGE_FILE_MACHINE_AMD64,
            rtype,
            addend,
            target,
            absolute: true,
            undefined_weak,
            site_rva: 0x1007,
            image_base: BASE,
        })
    }

    #[test]
    fn amd64_addr32nb_is_a_bfd_bitfield() {
        let nb = IMAGE_REL_AMD64_ADDR32NB;
        // A = 0x1234 - ImageBase is below -2**32 (the grid's CG-4).
        assert!(amd64(nb, 0x1234, 0x7fff_ffff, false).is_some());
        // A = -2**31 with a negative addend stays above -2**32.
        assert!(amd64(nb, 0xc000_0000, -0x10, false).is_none());
        assert!(amd64(nb, 0xc000_0000, -0x4000_0010, false).is_none());
        // An undefined weak symbol's zero is checked (CG-2).
        assert!(amd64(nb, 0, 0, true).is_some());
    }

    #[test]
    fn amd64_rel32_checks_the_sum_without_rejecting_a_representable_addend() {
        let rel = IMAGE_REL_AMD64_REL32;
        assert!(amd64(rel, 0xc000_100b, 0, false).is_none());
        assert!(amd64(rel, 0xc000_100a, 0, false).is_some());
        // A may be out of reach when the addend brings the final value back.
        assert!(amd64(rel, 0xc000_1000, 0x2000_0000, false).is_none());
        // Only plain REL32 to an undefined weak symbol wraps.
        assert!(amd64(rel, 0, 0, true).is_none());
        assert_eq!(amd64(rel + 1, 0, 0, true).as_deref(), Some("IMAGE_REL_AMD64_REL32_1"));
    }

    #[test]
    fn i386_disp32_wraps_its_distance_but_checks_the_addend_sum() {
        assert!(checked(IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_REL32, false));
        assert!(checked(IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_REL32, true));
        let disp = |target: u64, absolute: bool, addend: i32| {
            truncated(Field {
                machine: IMAGE_FILE_MACHINE_I386,
                rtype: IMAGE_REL_I386_REL32,
                addend,
                target,
                absolute,
                undefined_weak: false,
                site_rva: 0x2000,
                image_base: 0x40_0000,
            })
        };
        // The field's own label less 2**31: A = -4 and B = -2**31 overflow.
        assert_eq!(disp(0x2000, false, i32::MIN).as_deref(), Some("DISP32"));
        assert_eq!(disp(0x2008, false, i32::MAX).as_deref(), Some("DISP32"));
        assert!(disp(0x2004, false, i32::MAX).is_none());
        assert!(disp(0x2000, false, i32::MIN + 4).is_none());
        // A distance across the top of the address space wraps.
        assert!(disp(0xffff_f000, false, 0).is_none());
        assert!(disp(0x8040_1005, true, -1).is_none());
    }
}

pub mod start_stop;
