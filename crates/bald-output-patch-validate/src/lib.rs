use std::ops::Range;

use anyhow::{Context, Result};
use bald_elf::{Arch, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, SHF_EXECINSTR, SHT_NOBITS};
use bald_elf_abi::{Ehdr, Shdr};
use bald_layout_placement::EHDR_SIZE;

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
        .ok_or_else(|| bald_error::unsupported("patched output has an unsupported ELF machine"))?;
    if arch.is_32bit() {
        return Err(bald_error::unsupported(
            "32-bit incremental output patching is unsupported",
        ));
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

/// Native output bounds proven against the mapped file used for patching.
#[derive(Clone, Copy)]
pub struct ValidatedRange {
    start: usize,
    end: usize,
}

impl ValidatedRange {
    #[inline]
    pub const fn end(self) -> usize {
        self.end
    }

    #[inline]
    pub const fn len(self) -> usize {
        self.end - self.start
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.start == self.end
    }

    #[inline]
    pub fn as_range(self) -> Range<usize> {
        self.start..self.end
    }
}

pub struct ValidatedWindowPatch<'a> {
    output: ValidatedRange,
    input: &'a [u8],
    windows: Vec<ValidatedRange>,
    slot: ValidatedRange,
}

impl<'a> ValidatedWindowPatch<'a> {
    #[inline]
    pub const fn output(&self) -> ValidatedRange {
        self.output
    }

    #[inline]
    pub const fn input(&self) -> &'a [u8] {
        self.input
    }

    #[inline]
    pub fn windows(&self) -> &[ValidatedRange] {
        &self.windows
    }

    #[inline]
    pub const fn slot(&self) -> ValidatedRange {
        self.slot
    }
}

pub struct ValidatedWrite {
    output: ValidatedRange,
    bytes: [u8; 8],
}

impl ValidatedWrite {
    #[inline]
    pub const fn output(&self) -> ValidatedRange {
        self.output
    }

    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.output.len()]
    }
}

pub struct ValidatedResizePatch<'a> {
    output: ValidatedRange,
    input: &'a [u8],
    slot: ValidatedRange,
    writes: Vec<ValidatedWrite>,
}

impl<'a> ValidatedResizePatch<'a> {
    #[inline]
    pub const fn output(&self) -> ValidatedRange {
        self.output
    }

    #[inline]
    pub const fn input(&self) -> &'a [u8] {
        self.input
    }

    #[inline]
    pub const fn slot(&self) -> ValidatedRange {
        self.slot
    }

    #[inline]
    pub fn writes(&self) -> &[ValidatedWrite] {
        &self.writes
    }
}

/// New input bytes and the output range they are copied to.
pub struct ValidatedCopy<'a> {
    output: ValidatedRange,
    input: &'a [u8],
}

impl<'a> ValidatedCopy<'a> {
    #[inline]
    pub const fn output(&self) -> ValidatedRange {
        self.output
    }

    #[inline]
    pub const fn input(&self) -> &'a [u8] {
        self.input
    }
}

pub struct ValidatedGapsPatch<'a> {
    output: ValidatedRange,
    copies: Vec<ValidatedCopy<'a>>,
    slot: ValidatedRange,
}

impl<'a> ValidatedGapsPatch<'a> {
    #[inline]
    pub const fn output(&self) -> ValidatedRange {
        self.output
    }

    #[inline]
    pub fn copies(&self) -> &[ValidatedCopy<'a>] {
        &self.copies
    }

    #[inline]
    pub const fn slot(&self) -> ValidatedRange {
        self.slot
    }
}

pub enum ValidatedPatchOperation<'a> {
    Window(ValidatedWindowPatch<'a>),
    Gaps(ValidatedGapsPatch<'a>),
    FieldWrite(ValidatedWrite),
    Resize(ValidatedResizePatch<'a>),
}

/// A patch program whose ranges, widths and relocation semantics have all
/// been checked before the output is opened for mutation.
pub struct ValidatedPatchPlan<'a> {
    operations: Vec<ValidatedPatchOperation<'a>>,
    build_id: Option<ValidatedRange>,
}

impl<'a> ValidatedPatchPlan<'a> {
    pub fn into_parts(self) -> (Vec<ValidatedPatchOperation<'a>>, Option<ValidatedRange>) {
        (self.operations, self.build_id)
    }
}

pub fn validate_patch_plan<'a>(
    map: &[u8],
    plan: &'a bald_input_cache_patch::PatchPlan,
) -> Result<ValidatedPatchPlan<'a>> {
    use bald_input_cache_patch::{PatchMode, PatchReloc};

    let mut destinations = Vec::<Range<usize>>::new();
    let mut operations = Vec::new();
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
                    let output_end =
                        checked_end(output_offset, size, map.len(), "patch output range")?;
                    let input_end = checked_end(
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
                    let mut validated_windows = Vec::with_capacity(windows.len());
                    for window in windows {
                        if window.start < previous_end
                            || window.end < window.start
                            || window.end > size
                        {
                            anyhow::bail!(
                                "patch relocation windows overlap or exceed their section"
                            );
                        }
                        previous_end = window.end;
                        validated_windows.push(ValidatedRange {
                            start: output_offset + window.start,
                            end: output_offset + window.end,
                        });
                    }
                    operations.push(ValidatedPatchOperation::Window(ValidatedWindowPatch {
                        output: ValidatedRange {
                            start: output_offset,
                            end: output_end,
                        },
                        input: &patch_file.data[section.src_off..input_end],
                        windows: validated_windows,
                        slot: ValidatedRange {
                            start: output_offset,
                            end: owned_end,
                        },
                    }));
                }
                PatchMode::Gaps { copies, zero_to } => {
                    let Some(output_offset) = section.out_off else {
                        continue;
                    };
                    let output_offset = usize::try_from(output_offset)
                        .context("patch output offset exceeds address space")?;
                    let size = usize::try_from(section.size)
                        .context("patch section size exceeds address space")?;
                    let output_end =
                        checked_end(output_offset, size, map.len(), "patch output range")?;
                    let zero_to = usize::try_from(*zero_to)
                        .context("patch slot size exceeds address space")?;
                    let owned_end = checked_end(
                        output_offset,
                        size.max(zero_to),
                        map.len(),
                        "patch slot range",
                    )?;
                    if owned_end > output_offset {
                        destinations.push(output_offset..owned_end);
                    }
                    let (mut previous_input, mut previous_output) = (0usize, 0usize);
                    let mut validated_copies = Vec::with_capacity(copies.len());
                    for copy in copies {
                        let len = copy
                            .input_end
                            .checked_sub(copy.input_start)
                            .context("patch gap copy has a reversed input range")?;
                        let output_end = checked_end(copy.output_start, len, size, "gap copy")?;
                        if copy.input_start < previous_input || copy.output_start < previous_output
                        {
                            anyhow::bail!("patch gap copies overlap or are out of order");
                        }
                        (previous_input, previous_output) = (copy.input_end, output_end);
                        let input_start = section
                            .src_off
                            .checked_add(copy.input_start)
                            .context("patch gap input offset overflows")?;
                        let input_end =
                            checked_end(input_start, len, patch_file.data.len(), "gap input")?;
                        validated_copies.push(ValidatedCopy {
                            output: ValidatedRange {
                                start: output_offset + copy.output_start,
                                end: output_offset + output_end,
                            },
                            input: &patch_file.data[input_start..input_end],
                        });
                    }
                    operations.push(ValidatedPatchOperation::Gaps(ValidatedGapsPatch {
                        output: ValidatedRange {
                            start: output_offset,
                            end: output_end,
                        },
                        copies: validated_copies,
                        slot: ValidatedRange {
                            start: output_offset,
                            end: owned_end,
                        },
                    }));
                }
                PatchMode::FieldWrites { writes } => {
                    for write in writes {
                        let width = usize::from(write.width);
                        if width == 0 || width > std::mem::size_of::<u64>() {
                            anyhow::bail!("invalid field repair width");
                        }
                        let start = usize::try_from(write.output_offset)
                            .context("field repair offset exceeds address space")?;
                        let end = checked_end(start, width, map.len(), "field repair range")?;
                        destinations.push(start..end);
                        operations.push(ValidatedPatchOperation::FieldWrite(ValidatedWrite {
                            output: ValidatedRange { start, end },
                            bytes: write.value.to_le_bytes(),
                        }));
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
                    let output_end = checked_end(
                        output_offset,
                        new_size,
                        map.len(),
                        "resized patch output range",
                    )?;
                    let input_end = checked_end(
                        section.src_off,
                        new_size,
                        patch_file.data.len(),
                        "resized patch input range",
                    )?;
                    if slot > 0 {
                        destinations.push(output_offset..slot_end);
                    }
                    let mut writes = Vec::with_capacity(transplants.len());
                    for transplant in transplants {
                        let width = match transplant.reloc {
                            PatchReloc::Pc(width @ (2 | 4 | 8))
                            | PatchReloc::Abs(width @ (2 | 4 | 8)) => usize::from(width),
                            _ => anyhow::bail!("invalid relocation transplant width"),
                        };
                        let old_offset = usize::try_from(transplant.old_offset)
                            .context("old transplant offset exceeds address space")?;
                        let new_offset = usize::try_from(transplant.new_offset)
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
                        writes.push(compile_transplant(
                            map,
                            output_offset,
                            old_offset,
                            new_offset,
                            transplant.reloc,
                            width,
                        )?);
                    }
                    operations.push(ValidatedPatchOperation::Resize(ValidatedResizePatch {
                        output: ValidatedRange {
                            start: output_offset,
                            end: output_end,
                        },
                        input: &patch_file.data[section.src_off..input_end],
                        slot: ValidatedRange {
                            start: output_offset,
                            end: slot_end,
                        },
                        writes,
                    }));
                }
            }
        }
    }
    let build_id = plan
        .build_id
        .map(|descriptor| -> Result<_> {
            let start = usize::try_from(descriptor.output_offset)
                .context("build-id descriptor offset exceeds address space")?;
            let len =
                usize::try_from(descriptor.len).context("build-id length exceeds address space")?;
            if len == 0 || len > bald_layout_types::BUILD_ID_LEN {
                anyhow::bail!("invalid build-id descriptor length");
            }
            let end = checked_end(start, len, map.len(), "build-id descriptor")?;
            destinations.push(start..end);
            Ok(ValidatedRange { start, end })
        })
        .transpose()?;
    destinations.sort_unstable_by_key(|range| (range.start, range.end));
    if destinations
        .windows(2)
        .any(|pair| pair[1].start < pair[0].end)
    {
        anyhow::bail!("patch output ranges overlap");
    }
    Ok(ValidatedPatchPlan {
        operations,
        build_id,
    })
}

fn checked_end(start: usize, len: usize, limit: usize, label: &str) -> Result<usize> {
    start
        .checked_add(len)
        .filter(|&end| end <= limit)
        .with_context(|| format!("{label} out of bounds"))
}

fn compile_transplant(
    map: &[u8],
    output_offset: usize,
    old_offset: usize,
    new_offset: usize,
    kind: bald_input_cache_patch::PatchReloc,
    width: usize,
) -> Result<ValidatedWrite> {
    use bald_input_cache_patch::PatchReloc;

    let start = output_offset
        .checked_add(old_offset)
        .context("transplant output offset overflows")?;
    let end = start
        .checked_add(width)
        .context("old transplant range overflows")?;
    let old = map
        .get(start..end)
        .context("old transplant range exceeds output")?;
    let delta = i64::try_from(old_offset).context("old transplant offset exceeds i64")?
        - i64::try_from(new_offset).context("new transplant offset exceeds i64")?;
    let value = match kind {
        PatchReloc::Pc(2) => {
            let bytes: [u8; 2] = old.try_into().context("invalid PC16 transplant width")?;
            let adjusted = i64::from(i16::from_le_bytes(bytes)) + delta;
            u64::from(
                i16::try_from(adjusted)
                    .context("transplanted PC16 out of range")?
                    .cast_unsigned(),
            )
        }
        PatchReloc::Pc(4) => {
            let bytes: [u8; 4] = old.try_into().context("invalid PC32 transplant width")?;
            let adjusted = i64::from(i32::from_le_bytes(bytes)) + delta;
            u64::from(
                i32::try_from(adjusted)
                    .context("transplanted PC32 out of range")?
                    .cast_unsigned(),
            )
        }
        PatchReloc::Pc(8) => {
            let bytes: [u8; 8] = old.try_into().context("invalid PC64 transplant width")?;
            i64::from_le_bytes(bytes)
                .wrapping_add(delta)
                .cast_unsigned()
        }
        PatchReloc::Abs(2 | 4 | 8) => {
            let mut bytes = [0u8; 8];
            bytes[..width].copy_from_slice(old);
            u64::from_le_bytes(bytes)
        }
        _ => anyhow::bail!("invalid relocation transplant width"),
    };
    let output_start = output_offset
        .checked_add(new_offset)
        .context("new transplant output offset overflows")?;
    let output_end = output_start
        .checked_add(width)
        .context("new transplant output range overflows")?;
    Ok(ValidatedWrite {
        output: ValidatedRange {
            start: output_start,
            end: output_end,
        },
        bytes: value.to_le_bytes(),
    })
}
