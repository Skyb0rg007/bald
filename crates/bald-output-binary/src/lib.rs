use anyhow::{Context, Result};
use bald_elf_types::SHF_ALLOC;
use bald_error::implementation::integer_context as int_context;
use bald_layout_merge_types::OutputSection;
use std::path::Path;
/// `path` is where the ELF image is now: its working file while staged.
pub fn write_binary_image(path: &Path, outsecs: &[OutputSection]) -> Result<()> {
    let mut parts: Vec<(u64, u64, u64)> = outsecs
        .iter()
        .filter(|o| o.flags & SHF_ALLOC != 0 && !o.is_nobits() && o.size > 0)
        .map(|o| (o.lma.get(), o.offset.get(), o.size))
        .collect();
    if parts.is_empty() {
        std::fs::write(path, [])?;
        return Ok(());
    }
    parts.sort_unstable();
    let (base, image_len) = binary_image_span(&parts)?;
    let elf = std::fs::read(path).with_context(|| format!("re-reading {}", path.display()))?;
    let mut image = Vec::new();
    image
        .try_reserve_exact(image_len)
        .context("cannot allocate raw binary image")?;
    image.resize(image_len, 0);
    for (lma, offset, size) in parts {
        let from = usize::try_from(offset)
            .map_err(|e| int_context(e, "raw image source offset exceeds address space"))?;
        let to = usize::try_from(
            offset
                .checked_add(size)
                .context("raw image source range overflows")?,
        )
        .map_err(|e| int_context(e, "raw image source end exceeds address space"))?;
        let at = usize::try_from(lma - base)
            .map_err(|e| int_context(e, "raw image LMA exceeds address space"))?;
        let image_end = at
            .checked_add(
                usize::try_from(size)
                    .map_err(|e| int_context(e, "raw image section is too large"))?,
            )
            .context("raw image destination range overflows")?;
        let source = elf
            .get(from..to)
            .context("raw image section extends past the ELF file")?;
        let destination = image
            .get_mut(at..image_end)
            .context("raw image section extends past the image")?;
        destination.copy_from_slice(source);
    }
    std::fs::write(path, &image).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Overall LMA span of a sorted, non-empty raw-image section list.
pub fn binary_image_span(parts: &[(u64, u64, u64)]) -> Result<(u64, usize)> {
    let base = parts[0].0;
    let end = parts.iter().try_fold(base, |end, &(lma, _, size)| {
        Ok::<_, anyhow::Error>(
            end.max(
                lma.checked_add(size)
                    .context("raw image LMA range overflows")?,
            ),
        )
    })?;
    let len = usize::try_from(end - base)
        .map_err(|e| int_context(e, "raw binary image exceeds address space"))?;
    Ok((base, len))
}
