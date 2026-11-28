#![forbid(clippy::pub_use)]

use anyhow::{Context, Result};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff_types::{
    IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, IMAGE_SYM_CLASS_EXTERNAL,
};
use std::path::Path;

pub fn object(machine: u16, path: &Path, data: &[u8]) -> Result<Vec<u8>> {
    let size = u32::try_from(data.len()).context("PE binary input exceeds 32 bits")?;
    let symoff = size.checked_add(60).context("PE binary input is too large")?;
    let stem: String = path
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .map(|&byte| if byte.is_ascii_alphanumeric() { char::from(byte) } else { '_' })
        .collect();
    let mut out = vec![0; 60];
    Le::put_at::<u16>(&mut out, 0, machine);
    Le::put_at(&mut out, 2, 1u16);
    Le::put_at::<u32>(&mut out, 8, symoff);
    Le::put_at(&mut out, 12, 3u32);
    out[20..25].copy_from_slice(b".data");
    Le::put_at::<u32>(&mut out, 36, size);
    Le::put_at(&mut out, 40, 60u32);
    // The BFD binary backend has byte alignment, including in a PE link.
    let flags = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | 0x0010_0000;
    Le::put_at::<u32>(&mut out, 56, flags);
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
    Le::put_at::<u32>(&mut strings, 0, len);
    out.extend_from_slice(&strings);
    Ok(out)
}
