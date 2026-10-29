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
    gnu: bool,
    unloaded: bool,
    site: u64,
    base: &mut Vec<(u64, u16)>,
) -> Result<()> {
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
                    field(&mut bytes, relocation, gnu, unloaded, 0x1234, &mut bases).unwrap();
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
                assert!(field(&mut bytes, relocation, gnu, false, 0, &mut bases).is_err());
                assert_eq!(bytes, [0xa5; 3]);
                assert!(bases.is_empty());
            }
            let relocation = Reloc {
                virtual_address: u32::MAX,
                symbol: SymbolId::from_usize_unchecked(0),
                rtype: 0,
            };
            assert!(field(&mut [], relocation, gnu, false, 0, &mut vec![]).is_ok());
        }
    }
}
