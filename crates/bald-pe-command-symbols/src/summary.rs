//! Symbol/directive-only COFF objects used during LTO selection.
use crate::IMAGE_SYM_CLASS_EXTERNAL;
use anyhow::Result;

/// The resolver consumes only symbol and directive metadata from this object.
/// These views are replaced before section layout or PDB collection.
pub fn object(machine: u16, directives: &[u8], symbols: &[(&[u8], i16, u32)]) -> Result<Vec<u8>> {
    let mut out = vec![0; 100];
    out[..2].copy_from_slice(&machine.to_le_bytes());
    out[2..4].copy_from_slice(&2u16.to_le_bytes());
    out[20..25].copy_from_slice(b".text");
    out[56..60].copy_from_slice(&0x60000020u32.to_le_bytes());
    out[60..68].copy_from_slice(b".drectve");
    out[76..80].copy_from_slice(&u32::try_from(directives.len())?.to_le_bytes());
    out[80..84].copy_from_slice(&100u32.to_le_bytes());
    out[96..100].copy_from_slice(&0x00100a00u32.to_le_bytes());
    out.extend_from_slice(directives);
    let symoff = u32::try_from(out.len())?;
    out[8..12].copy_from_slice(&symoff.to_le_bytes());
    // An i386 view stays in the link (for its directives) once compiled: an
    // absolute @feat.00 with bit 0 marks it, which has no code, as
    // /SAFESEH-compatible, as LLVM marks the object it generates.
    let feature = (machine == bald_coff_types::IMAGE_FILE_MACHINE_I386).then_some((
        &b"@feat.00"[..],
        -1i16,
        1u32,
        3u8,
    ));
    let symbols = symbols
        .iter()
        .map(|&(name, section, value)| (name, section, value, IMAGE_SYM_CLASS_EXTERNAL))
        .chain(feature);
    let mut count = 0u32;
    let mut strings = vec![0; 4];
    for (name, section, value, class) in symbols {
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(strings.len())?.to_le_bytes());
        strings.extend_from_slice(name);
        strings.push(0);
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&section.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&[class, 0]);
        count += 1;
    }
    out[12..16].copy_from_slice(&count.to_le_bytes());
    let len = u32::try_from(strings.len())?;
    strings[..4].copy_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&strings);
    Ok(out)
}
