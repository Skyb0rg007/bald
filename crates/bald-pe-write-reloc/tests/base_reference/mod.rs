// Frozen implementation from 68221ac8c for differential checks.
use anyhow::{Context, Result, bail};
use bald_pe_write_plan::IMAGE_REL_BASED_ABSOLUTE;
/// Build the `.reloc` section from collected base-relocation sites, grouped
/// into per-4KB-page blocks (each block 4-byte aligned).
pub fn build_reloc(sites: &[(u64, u16)]) -> Result<Vec<u8>> {
    if sites.is_empty() {
        return Ok(Vec::new());
    }
    let mut sorted = sites.to_vec();
    sorted.sort_by_key(|&(rva, _)| rva);
    let mut out = Vec::new();
    let mut i = 0;
    while i < sorted.len() {
        let page = sorted[i].0 & !0xFFF;
        let mut entries: Vec<u16> = Vec::new();
        while i < sorted.len() && (sorted[i].0 & !0xFFF) == page {
            let (rva, kind) = sorted[i];
            if kind > 0xf {
                bail!("PE base relocation kind {kind:#x} exceeds four bits");
            }
            let offset = u16::try_from(rva - page)
                .context("PE base relocation page offset exceeds 12 bits")?;
            entries.push((kind << 12) | offset);
            i += 1;
        }
        if entries.len() % 2 == 1 {
            entries.push(IMAGE_REL_BASED_ABSOLUTE << 12); // pad to 4-byte
        }
        let block_size = entries
            .len()
            .checked_mul(2)
            .and_then(|size| size.checked_add(8))
            .context("PE base-relocation block size exceeds usize")?;
        let page = u32::try_from(page).context("PE base-relocation RVA exceeds u32")?;
        let block_size =
            u32::try_from(block_size).context("PE base-relocation block size exceeds u32")?;
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&block_size.to_le_bytes());
        for e in entries {
            out.extend_from_slice(&e.to_le_bytes());
        }
    }
    Ok(out)
}
