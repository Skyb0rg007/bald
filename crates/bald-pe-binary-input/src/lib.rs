//! GNU binary inputs represented as ordinary COFF data and absolute symbols.
#![forbid(clippy::pub_use)]
use anyhow::{Context, Result};
use bald_coff_types::{
    IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
    IMAGE_SYM_CLASS_EXTERNAL,
};
use std::path::Path;

pub fn object(machine: u16, path: &Path, data: &[u8]) -> Result<Vec<u8>> {
    let size = u32::try_from(data.len()).context("PE binary input exceeds 32 bits")?;
    let symoff = size
        .checked_add(60)
        .context("PE binary input is too large")?;
    let stem: String = path
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .map(|&byte| {
            if byte.is_ascii_alphanumeric() {
                char::from(byte)
            } else {
                '_'
            }
        })
        .collect();
    let mut out = vec![0; 60];
    out[..2].copy_from_slice(&machine.to_le_bytes());
    out[2..4].copy_from_slice(&1u16.to_le_bytes());
    out[8..12].copy_from_slice(&symoff.to_le_bytes());
    out[12..16].copy_from_slice(&3u32.to_le_bytes());
    out[20..25].copy_from_slice(b".data");
    out[36..40].copy_from_slice(&size.to_le_bytes());
    out[40..44].copy_from_slice(&60u32.to_le_bytes());
    // The BFD binary backend has byte alignment, including in a PE link.
    let flags =
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | 0x0010_0000;
    out[56..60].copy_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(data);
    let mut strings = vec![0; 4];
    for (suffix, value, section) in [("start", 0, 1i16), ("end", size, 1), ("size", size, -1)] {
        let name = format!("_binary_{stem}_{suffix}");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(strings.len())?.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&section.to_le_bytes());
        out.extend_from_slice(&[0, 0, IMAGE_SYM_CLASS_EXTERNAL, 0]);
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    let len = u32::try_from(strings.len())?;
    strings[..4].copy_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&strings);
    Ok(out)
}
