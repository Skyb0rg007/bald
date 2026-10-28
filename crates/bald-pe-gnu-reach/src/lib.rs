//! GNU ld's (BFD's) overflow checks on x86 PE relocation fields, which
//! lld-link and LLD's MinGW driver do not make: they truncate.

use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, IMAGE_REL_AMD64_ADDR32,
    IMAGE_REL_AMD64_ADDR32NB, IMAGE_REL_AMD64_REL32, IMAGE_REL_AMD64_REL32_5, IMAGE_REL_I386_REL32,
};

/// A relocation GNU ld may refuse as "truncated to fit".
#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub machine: u16,
    pub rtype: u16,
    /// The field's in-place addend (BFD's B, which its check adds last).
    pub addend: i32,
    /// The target's RVA, or its value when absolute.
    pub target: u64,
    pub absolute: bool,
    /// An unresolved weak reference at its absolute fallback.
    pub undefined_weak: bool,
    pub site_rva: u64,
    pub image_base: u64,
}

/// Whether GNU ld checks `rtype`'s reach on `machine` for a target that is
/// (or is not) absolute: AMD64's RVA and displacements to absolute symbols,
/// and every i386 displacement.
#[inline]
pub fn checked(machine: u16, rtype: u16, absolute: bool) -> bool {
    (machine == IMAGE_FILE_MACHINE_AMD64 && rtype == IMAGE_REL_AMD64_ADDR32)
        || (absolute
            && machine == IMAGE_FILE_MACHINE_AMD64
            && (rtype == IMAGE_REL_AMD64_ADDR32NB
                || (IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5).contains(&rtype)))
        || (machine == IMAGE_FILE_MACHINE_I386 && rtype == IMAGE_REL_I386_REL32)
}

/// BFD's name of the relocation when GNU ld refuses `field`, as
/// `_bfd_relocate_contents` checks A (the target less the place) and then
/// A + B (B the field's addend). AMD64's ADDR32NB is a bitfield: A in
/// [-2**32, 2**32), and like-signed A and B keep the sum there; its REL32
/// forms are signed: A and A + B fit 32 bits. i386 addresses are 32 bits,
/// so only like-signed A and B whose sum flips sign overflow DISP32. GNU
/// lets a plain REL32 to an undefined weak symbol (`if (f) f();`) wrap.
pub fn truncated(field: Field) -> Option<String> {
    if !checked(field.machine, field.rtype, field.absolute) {
        return None;
    }
    if field.machine == IMAGE_FILE_MACHINE_AMD64 && field.rtype == IMAGE_REL_AMD64_ADDR32 {
        let address = i128::from(field.target)
            + if field.absolute {
                0
            } else {
                i128::from(field.image_base)
            };
        return (!(-(1i128 << 32)..(1i128 << 32)).contains(&(address + i128::from(field.addend))))
            .then(|| "IMAGE_REL_AMD64_ADDR32".to_owned());
    }
    let target = i128::from(field.target)
        - if field.absolute {
            i128::from(field.image_base)
        } else {
            0
        };
    let b = i128::from(field.addend);
    if field.machine == IMAGE_FILE_MACHINE_I386 {
        let a = (target - i128::from(field.site_rva) - 4).rem_euclid(1 << 32);
        let a = i32::from_le_bytes(u32::try_from(a).ok()?.to_le_bytes());
        return a
            .checked_add(field.addend)
            .is_none()
            .then(|| "DISP32".to_owned());
    }
    if field.rtype == IMAGE_REL_AMD64_ADDR32NB {
        let span = -(1i128 << 32)..1i128 << 32;
        let fits =
            span.contains(&target) && ((target < 0) != (b < 0) || span.contains(&(target + b)));
        return (!fits).then(|| "IMAGE_REL_AMD64_ADDR32NB".to_owned());
    }
    if field.undefined_weak && field.rtype == IMAGE_REL_AMD64_REL32 {
        return None;
    }
    let extra = field.rtype - IMAGE_REL_AMD64_REL32;
    let a = target - i128::from(field.site_rva) - 4 - i128::from(extra);
    if i32::try_from(a).is_ok() && i32::try_from(a + b).is_ok() {
        return None;
    }
    Some(match extra {
        0 => "IMAGE_REL_AMD64_REL32".to_owned(),
        extra => format!("IMAGE_REL_AMD64_REL32_{extra}"),
    })
}

#[cfg(test)]
mod tests {
    use super::{Field, truncated};
    use bald_coff_types::{
        IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, IMAGE_REL_AMD64_ADDR32,
        IMAGE_REL_AMD64_ADDR32NB, IMAGE_REL_AMD64_REL32, IMAGE_REL_I386_REL32,
    };

    const BASE: u64 = 0x1_4000_0000;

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
    fn amd64_rel32_checks_the_target_and_the_sum() {
        let rel = IMAGE_REL_AMD64_REL32;
        assert!(amd64(rel, 0xc000_100b, 0, false).is_none());
        assert!(amd64(rel, 0xc000_100a, 0, false).is_some());
        // A out of reach is refused even when the addend brings it back.
        assert!(amd64(rel, 0xc000_1000, 0x2000_0000, false).is_some());
        // Only plain REL32 to an undefined weak symbol wraps.
        assert!(amd64(rel, 0, 0, true).is_none());
        assert_eq!(
            amd64(rel + 1, 0, 0, true).as_deref(),
            Some("IMAGE_REL_AMD64_REL32_1")
        );
    }

    #[test]
    fn i386_disp32_overflows_on_a_sign_flip() {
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
        // The field's own label less 2**31 (the grid's CG-5).
        assert!(disp(0x2000, false, i32::MIN).is_some());
        assert!(disp(0x2000, false, 0x7fff_fff0).is_none());
        // Far absolute targets wrap in the 32-bit address space ...
        assert!(disp(0x8050_0000, true, 0).is_none());
        assert!(disp(0x8050_0000, true, 0x7ff0_0000).is_none());
        // ... unless a like-signed addend flips the sum's sign.
        assert!(disp(0x8050_0000, true, i32::MIN).is_some());
    }
}
