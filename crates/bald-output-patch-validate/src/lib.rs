use std::ops::Range;

use anyhow::{Context, Result};
use bald_elf::{Arch, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, SHF_EXECINSTR, SHT_NOBITS};
use bald_elf_abi::{Ehdr, Shdr};
use bald_layout_types::EHDR_SIZE;

/// The executable file ranges of an already-written output, and the machine
/// it is for: what a patch needs to fill slack the way the writer did.
pub fn patched_exec_ranges(map: &[u8]) -> Result<(Arch, Vec<(usize, usize)>)> {
    let header_bytes = map
        .get(..usize::try_from(EHDR_SIZE).expect("ELF header size fits usize"))
        .context("patched output has a truncated ELF header")?;
    let ehdr: Ehdr = bytemuck::try_pod_read_unaligned(header_bytes)
        .map_err(|_| anyhow::anyhow!("patched output has an invalid ELF header"))?;
    if ehdr.e_ident[..4] != ELF_MAGIC
        || ehdr.e_ident[4] != ELFCLASS64
        || ehdr.e_ident[5] != ELFDATA2LSB
        || ehdr.e_ident[6] != EV_CURRENT
    {
        anyhow::bail!("patched output is not a supported 64-bit ELF file");
    }
    let arch = Arch::from_machine(ehdr.e_machine)
        .context("patched output has an unsupported ELF machine")?;
    if arch.is_32bit() {
        anyhow::bail!("32-bit incremental output patching is unsupported");
    }
    let entry_size = std::mem::size_of::<Shdr>();
    if ehdr.e_shoff == 0 || usize::from(ehdr.e_shentsize) != entry_size {
        anyhow::bail!("patched output has no valid section-header table");
    }
    let start = usize::try_from(ehdr.e_shoff)
        .context("patched output section-header offset does not fit in memory")?;
    let section_count = if ehdr.e_shnum == 0 {
        let first_end = start
            .checked_add(entry_size)
            .context("patched output section-header range overflows")?;
        let first = map
            .get(start..first_end)
            .context("patched output has a truncated section-header table")?;
        let section: Shdr = bytemuck::pod_read_unaligned(first);
        usize::try_from(section.sh_size)
            .context("patched output section-header count does not fit in memory")?
    } else {
        usize::from(ehdr.e_shnum)
    };
    if section_count == 0 {
        anyhow::bail!("patched output has no section headers");
    }
    let table_size = section_count
        .checked_mul(entry_size)
        .context("patched output section-header table is too large")?;
    let end = start
        .checked_add(table_size)
        .context("patched output section-header table overflows")?;
    let table = map
        .get(start..end)
        .context("patched output has a truncated section-header table")?;

    let mut ranges = Vec::new();
    for bytes in table.chunks_exact(entry_size) {
        let section: Shdr = bytemuck::pod_read_unaligned(bytes);
        if section.sh_flags & SHF_EXECINSTR == 0 || section.sh_type == SHT_NOBITS {
            continue;
        }
        let range_start = usize::try_from(section.sh_offset)
            .context("patched output section offset does not fit in memory")?;
        let range_end = section
            .sh_offset
            .checked_add(section.sh_size)
            .and_then(|end| usize::try_from(end).ok())
            .filter(|&end| end <= map.len())
            .context("patched output has an invalid executable section range")?;
        ranges.push((range_start, range_end));
    }
    Ok((arch, ranges))
}

pub fn validate_patch_plan(
    map: &[u8],
    plan: &bald_input_cache_patch::PatchPlan,
) -> Result<Option<Range<usize>>> {
    use bald_input_cache_patch::{PatchMode, PatchReloc};

    let mut destinations = Vec::<Range<usize>>::new();
    for patch_file in &plan.files {
        for section in &patch_file.secs {
            match &section.mode {
                PatchMode::Window { windows, zero_to } => {
                    let Some(output_offset) = section.out_off else {
                        continue;
                    };
                    let output_offset = usize::try_from(output_offset)
                        .context("patch output offset exceeds address space")?;
                    let size = usize::try_from(section.size)
                        .context("patch section size exceeds address space")?;
                    checked_end(output_offset, size, map.len(), "patch output range")?;
                    checked_end(
                        section.src_off,
                        size,
                        patch_file.data.len(),
                        "patch input range",
                    )?;
                    let zero_to = usize::try_from(*zero_to)
                        .context("patch slot size exceeds address space")?;
                    let owned_len = size.max(zero_to);
                    let owned_end =
                        checked_end(output_offset, owned_len, map.len(), "patch slot range")?;
                    if owned_len > 0 {
                        destinations.push(output_offset..owned_end);
                    }
                    let mut previous_end = 0usize;
                    for &(start, end) in windows {
                        if start < previous_end || end < start || end > size {
                            anyhow::bail!(
                                "patch relocation windows overlap or exceed their section"
                            );
                        }
                        previous_end = end;
                    }
                }
                PatchMode::FieldWrites { writes } => {
                    for &(offset, _, width) in writes {
                        let width = usize::from(width);
                        if width == 0 || width > std::mem::size_of::<u64>() {
                            anyhow::bail!("invalid field repair width");
                        }
                        let start = usize::try_from(offset)
                            .context("field repair offset exceeds address space")?;
                        let end = checked_end(start, width, map.len(), "field repair range")?;
                        destinations.push(start..end);
                    }
                }
                PatchMode::Resize {
                    new_size,
                    slot,
                    transplants,
                    ..
                } => {
                    let Some(output_offset) = section.out_off else {
                        continue;
                    };
                    let output_offset = usize::try_from(output_offset)
                        .context("patch output offset exceeds address space")?;
                    let old_size = usize::try_from(section.size)
                        .context("old patch section size exceeds address space")?;
                    let new_size = usize::try_from(*new_size)
                        .context("new patch section size exceeds address space")?;
                    let slot =
                        usize::try_from(*slot).context("patch slot size exceeds address space")?;
                    if old_size > slot || new_size > slot {
                        anyhow::bail!("resized patch section exceeds its slot");
                    }
                    let slot_end =
                        checked_end(output_offset, slot, map.len(), "resized patch slot")?;
                    checked_end(
                        section.src_off,
                        new_size,
                        patch_file.data.len(),
                        "resized patch input range",
                    )?;
                    if slot > 0 {
                        destinations.push(output_offset..slot_end);
                    }
                    for &(old_offset, new_offset, kind) in transplants {
                        let width = match kind {
                            PatchReloc::Pc(width @ (2 | 4 | 8))
                            | PatchReloc::Abs(width @ (2 | 4 | 8)) => usize::from(width),
                            _ => anyhow::bail!("invalid relocation transplant width"),
                        };
                        let old_offset = usize::try_from(old_offset)
                            .context("old transplant offset exceeds address space")?;
                        let new_offset = usize::try_from(new_offset)
                            .context("new transplant offset exceeds address space")?;
                        let old_end = old_offset
                            .checked_add(width)
                            .context("old transplant range overflows")?;
                        let new_end = new_offset
                            .checked_add(width)
                            .context("new transplant range overflows")?;
                        // A previous incremental resize may have moved the
                        // old relocation past the layout-time content size;
                        // the stable slot is the readable old bound.
                        if old_end > slot || new_end > new_size {
                            anyhow::bail!("relocation transplant exceeds its section");
                        }
                        validate_transplant_value(
                            map,
                            output_offset,
                            old_offset,
                            new_offset,
                            kind,
                        )?;
                    }
                }
            }
        }
    }
    let build_id = plan
        .build_id
        .map(|(offset, len)| -> Result<_> {
            let start = usize::try_from(offset)
                .context("build-id descriptor offset exceeds address space")?;
            let len = usize::try_from(len).context("build-id length exceeds address space")?;
            if len == 0 || len > bald_layout_types::BUILD_ID_LEN {
                anyhow::bail!("invalid build-id descriptor length");
            }
            let end = checked_end(start, len, map.len(), "build-id descriptor")?;
            destinations.push(start..end);
            Ok(start..end)
        })
        .transpose()?;
    destinations.sort_unstable_by_key(|range| (range.start, range.end));
    if destinations
        .windows(2)
        .any(|pair| pair[1].start < pair[0].end)
    {
        anyhow::bail!("patch output ranges overlap");
    }
    Ok(build_id)
}

fn checked_end(start: usize, len: usize, limit: usize, label: &str) -> Result<usize> {
    start
        .checked_add(len)
        .filter(|&end| end <= limit)
        .with_context(|| format!("{label} out of bounds"))
}

fn validate_transplant_value(
    map: &[u8],
    output_offset: usize,
    old_offset: usize,
    new_offset: usize,
    kind: bald_input_cache_patch::PatchReloc,
) -> Result<()> {
    use bald_input_cache_patch::PatchReloc;

    let start = output_offset
        .checked_add(old_offset)
        .context("transplant output offset overflows")?;
    let delta = i64::from(u32::try_from(old_offset).context("old transplant offset exceeds u32")?)
        - i64::from(u32::try_from(new_offset).context("new transplant offset exceeds u32")?);
    match kind {
        PatchReloc::Pc(2) => {
            let bytes: [u8; 2] = map[start..start + 2]
                .try_into()
                .expect("prevalidated PC16 transplant range");
            let adjusted = i64::from(i16::from_le_bytes(bytes)) + delta;
            i16::try_from(adjusted).context("transplanted PC16 out of range")?;
        }
        PatchReloc::Pc(4) => {
            let bytes: [u8; 4] = map[start..start + 4]
                .try_into()
                .expect("prevalidated PC32 transplant range");
            let adjusted = i64::from(i32::from_le_bytes(bytes)) + delta;
            i32::try_from(adjusted).context("transplanted PC32 out of range")?;
        }
        PatchReloc::Pc(8) | PatchReloc::Abs(2 | 4 | 8) => {}
        _ => anyhow::bail!("invalid relocation transplant width"),
    }
    Ok(())
}
