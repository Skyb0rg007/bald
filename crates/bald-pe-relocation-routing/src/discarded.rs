//! Discarded i386 locals: GNU zeros the field; LLD preserves the input addend.
use anyhow::Result;
use bald_coff_types::{
    IMAGE_REL_I386_ABSOLUTE, IMAGE_REL_I386_DIR32, IMAGE_REL_I386_DIR32NB, IMAGE_REL_I386_REL32,
    IMAGE_REL_I386_SECREL, IMAGE_REL_I386_SECTION, Reloc,
};

#[cold]
pub fn field(
    bytes: &mut [u8],
    relocation: Reloc,
    machine: u16,
    gnu: bool,
    unloaded: bool,
    site: u64,
    base: &mut Vec<(u64, u16)>,
) -> Result<()> {
    if machine != bald_coff_types::IMAGE_FILE_MACHINE_I386 {
        return address_field(bytes, relocation, machine, gnu);
    }
    let width = match relocation.rtype {
        IMAGE_REL_I386_ABSOLUTE => return Ok(()),
        IMAGE_REL_I386_SECTION => 2,
        IMAGE_REL_I386_DIR32
        | IMAGE_REL_I386_DIR32NB
        | IMAGE_REL_I386_REL32
        | IMAGE_REL_I386_SECREL => 4,
        other => {
            return Err(bald_error::unsupported(format!(
                "unsupported i386 relocation type {other:#x}"
            )));
        }
    };
    let at = relocation.virtual_address as usize;
    let len = bytes.len();
    let field = bytes.get_mut(at..at.saturating_add(width)).ok_or_else(|| {
        bald_error::implementation::missing_message(format!(
            "relocation field at {at:#x} (+{width} bytes) is outside the {len:#x}-byte image"
        ))
    })?;
    if !gnu {
        return Ok(());
    }
    field.fill(0);
    // BFD retains these ordinary loader fixups, including SECTION's HIGH16
    // and SECREL's HIGHLOW. EH/debug tombstones must remain null under ASLR.
    if !unloaded {
        match relocation.rtype {
            IMAGE_REL_I386_DIR32 | IMAGE_REL_I386_SECREL => base.push((site, 3)),
            IMAGE_REL_I386_SECTION => base.push((site, 2)),
            IMAGE_REL_I386_ABSOLUTE | IMAGE_REL_I386_DIR32NB | IMAGE_REL_I386_REL32 => {}
            _ => unreachable!("validated above"),
        }
    }
    Ok(())
}

/// Non-i386 discarded address fields: GNU zeros, LLD retains the addend.
#[cold]
fn address_field(bytes: &mut [u8], relocation: Reloc, machine: u16, gnu: bool) -> Result<()> {
    use bald_coff_types::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64};
    let width = match (machine, relocation.rtype) {
        (_, 0) => return Ok(()),
        (IMAGE_FILE_MACHINE_AMD64, 1) | (IMAGE_FILE_MACHINE_ARM64, 14) => 8,
        (IMAGE_FILE_MACHINE_AMD64, 10) | (IMAGE_FILE_MACHINE_ARM64, 13) => 2,
        (IMAGE_FILE_MACHINE_AMD64, 2..=9 | 11) | (IMAGE_FILE_MACHINE_ARM64, 1..=2 | 8 | 17) => 4,
        _ => {
            return Err(bald_error::unsupported(
                "unsupported discarded PE address relocation",
            ));
        }
    };
    let at = relocation.virtual_address as usize;
    let field = bytes.get_mut(at..at.saturating_add(width)).ok_or_else(|| {
        bald_error::invalid_invocation("discarded PE relocation field is outside its section")
    })?;
    if gnu {
        field.fill(0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::field;
    use bald_coff_types::{Reloc, SymbolId};

    #[test]
    fn discarded_fields_preserve_lld_addends_and_gnu_loader_policy() {
        for (kind, width, base_kind) in [
            (6, 4, Some(3)),
            (7, 4, None),
            (20, 4, None),
            (10, 2, Some(2)),
            (11, 4, Some(3)),
        ] {
            for gnu in [false, true] {
                for unloaded in [false, true] {
                    let relocation = Reloc {
                        virtual_address: 2,
                        symbol: SymbolId::from_usize_unchecked(0),
                        rtype: kind,
                    };
                    let mut bytes = [0xa5; 8];
                    let mut bases = vec![];
                    field(
                        &mut bytes,
                        relocation,
                        bald_coff_types::IMAGE_FILE_MACHINE_I386,
                        gnu,
                        unloaded,
                        0x1234,
                        &mut bases,
                    )
                    .unwrap();
                    assert_eq!(&bytes[..2], &[0xa5; 2]);
                    assert_eq!(&bytes[2 + width..], &[0xa5; 8][2 + width..]);
                    assert!(
                        bytes[2..2 + width]
                            .iter()
                            .all(|&b| b == if gnu { 0 } else { 0xa5 })
                    );
                    assert_eq!(
                        bases,
                        base_kind
                            .filter(|_| gnu && !unloaded)
                            .map(|kind| vec![(0x1234, kind)])
                            .unwrap_or_default()
                    );
                }
            }
        }
    }

    #[test]
    fn discarded_non_i386_addresses_keep_personality_tombstones_and_bounds() {
        for (machine, kind, width) in [
            (0x8664, 1, 8),
            (0xaa64, 14, 8),
            (0x8664, 2, 4),
            (0xaa64, 1, 4),
            (0x8664, 10, 2),
            (0xaa64, 13, 2),
        ] {
            for gnu in [false, true] {
                let reloc = Reloc {
                    virtual_address: 1,
                    symbol: SymbolId::from_usize_unchecked(0),
                    rtype: kind,
                };
                let mut bytes = [0xa5; 10];
                let mut base = vec![];
                field(&mut bytes, reloc, machine, gnu, true, 0, &mut base).unwrap();
                assert_eq!(bytes[0], 0xa5);
                assert_eq!(bytes[width + 1], 0xa5);
                assert!(
                    bytes[1..width + 1]
                        .iter()
                        .all(|&b| b == if gnu { 0 } else { 0xa5 })
                );
                assert!(base.is_empty());
                assert!(
                    field(&mut bytes[..width], reloc, machine, gnu, true, 0, &mut base).is_err()
                );
            }
        }
    }

    #[test]
    fn malformed_discarded_fields_still_fail_without_modifying_bytes() {
        for gnu in [false, true] {
            for kind in [6, 7, 20, 10, 11, 0xffff] {
                let mut bytes = [0xa5; 3];
                let mut bases = vec![];
                let relocation = Reloc {
                    virtual_address: 2,
                    symbol: SymbolId::from_usize_unchecked(0),
                    rtype: kind,
                };
                assert!(
                    field(
                        &mut bytes,
                        relocation,
                        bald_coff_types::IMAGE_FILE_MACHINE_I386,
                        gnu,
                        false,
                        0,
                        &mut bases
                    )
                    .is_err()
                );
                assert_eq!(bytes, [0xa5; 3]);
                assert!(bases.is_empty());
            }
            let relocation = Reloc {
                virtual_address: u32::MAX,
                symbol: SymbolId::from_usize_unchecked(0),
                rtype: 0,
            };
            assert!(
                field(
                    &mut [],
                    relocation,
                    bald_coff_types::IMAGE_FILE_MACHINE_I386,
                    gnu,
                    false,
                    0,
                    &mut vec![]
                )
                .is_ok()
            );
        }
    }
}
