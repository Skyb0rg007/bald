//! Symbol/directive-only COFF objects used during LTO selection.

use crate::IMAGE_SYM_CLASS_EXTERNAL;
use anyhow::Result;
use bald_binary_read::endian::{ByteOrder, Le};

/// The resolver consumes only symbol and directive metadata from this object.
/// These views are replaced before section layout or PDB collection.
pub fn object(machine: u16, directives: &[u8], symbols: &[(&[u8], i16, u32)]) -> Result<Vec<u8>> {
    let mut out = vec![0; 100];
    Le::put_at::<u16>(&mut out, 0, machine);
    Le::put_at(&mut out, 2, 2u16);
    out[20..25].copy_from_slice(b".text");
    Le::put_at::<u32>(&mut out, 56, 0x60000020u32);
    out[60..68].copy_from_slice(b".drectve");
    Le::put_at(&mut out, 76, u32::try_from(directives.len())?);
    Le::put_at(&mut out, 80, 100u32);
    Le::put_at::<u32>(&mut out, 96, 0x00100a00u32);
    out.extend_from_slice(directives);
    let symoff = u32::try_from(out.len())?;
    Le::put_at::<u32>(&mut out, 8, symoff);
    // An i386 view stays in the link (for its directives) once compiled: an
    // absolute @feat.00 with bit 0 marks it, which has no code, as
    // /SAFESEH-compatible, as LLVM marks the object it generates.
    let feature = (machine == bald_coff_types::IMAGE_FILE_MACHINE_I386).then_some((&b"@feat.00"[..], -1i16, 1u32, 3u8));
    let symbols =
        symbols.iter().map(|&(name, section, value)| (name, section, value, IMAGE_SYM_CLASS_EXTERNAL)).chain(feature);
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
    Le::put_at::<u32>(&mut out, 12, count);
    let len = u32::try_from(strings.len())?;
    Le::put_at::<u32>(&mut strings, 0, len);
    out.extend_from_slice(&strings);
    Ok(out)
}
