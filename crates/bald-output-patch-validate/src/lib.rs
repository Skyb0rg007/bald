use bald_error::implementation::integer_context as int_context;
use bald_input_patch_relocs::PatchReloc;
use std::ops::Range;
mod loader;
use anyhow::{Context, Result};
use bald_elf_image_headers::section_table;
use bald_elf_types::{
    Arch, ELFCLASS32, ELFDATA2MSB, SHF_EXECINSTR, SHN_XINDEX, SHT_NOBITS, SHT_PROGBITS,
};
/// The executable file ranges of an already-written output, and the machine it is for: what a patch needs to fill slack the way the writer did.
pub fn patched_exec_ranges(map: &[u8]) -> Result<(Arch, Vec<(usize, usize)>)> {
    let (ehdr, table) = section_table(map)?;
    let arch = Arch::from_ident(
        ehdr.machine,
        ehdr.ident[4] == ELFCLASS32,
        ehdr.ident[5] == ELFDATA2MSB,
    )
    .ok_or_else(|| bald_error::unsupported("patched output has an unsupported ELF machine"))?;
    let mut ranges = Vec::new();
    for section in table {
        if section.sh_flags & SHF_EXECINSTR == 0 || section.sh_type == SHT_NOBITS {
            continue;
        }
        let range_start = usize::try_from(section.sh_offset).map_err(|error| {
            int_context(
                error,
                "patched output section offset does not fit in memory",
            )
        })?;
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
/// The file ranges of the output sections that give their code sections
/// --incremental slots: executable `.text*` ones (see
/// `bald_layout_bin_names::incremental_pad_eligible`). A slot can only be trusted inside one; anywhere else the bytes after a section belong to
/// whatever the layout put there.
fn slotted_ranges(map: &[u8]) -> Result<Vec<Range<usize>>> {
    let (ehdr, table) = section_table(map)?;
    let header = |index: usize| table.get(index).copied();
    let shstrndx = match ehdr.names_index {
        SHN_XINDEX => header(0).map_or(0, |first| first.sh_link as usize),
        index => usize::from(index),
    };
    let names = header(shstrndx)
        .and_then(|strtab| {
            let start = usize::try_from(strtab.sh_offset).ok()?;
            let end = start.checked_add(usize::try_from(strtab.sh_size).ok()?)?;
            map.get(start..end)
        })
        .context("patched output has no section-name table")?;
    let mut ranges = Vec::new();
    for section in table {
        let name = names.get(section.sh_name as usize..).unwrap_or_default();
        if section.sh_flags & SHF_EXECINSTR != 0
            && section.sh_type == SHT_PROGBITS
            && name.starts_with(b".text")
            && let Ok(start) = usize::try_from(section.sh_offset)
            && let Some(end) = usize::try_from(section.sh_size)
                .ok()
                .and_then(|size| start.checked_add(size))
        {
            ranges.push(start..end);
        }
    }
    Ok(ranges)
}
/// A patch that writes or fills a section's slot past its size must stay inside a slotted output section: elsewhere no slot was laid out, and the
/// bytes there are a neighbour's.
fn check_slot(slotted: &[Range<usize>], slot: &Range<usize>) -> Result<()> {
    if slotted
        .iter()
        .any(|range| range.start <= slot.start && slot.end <= range.end)
    {
        Ok(())
    } else {
        anyhow::bail!("a patched section's slot lies outside the code sections given slots")
    }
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
#[derive(Clone)]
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
    CodeRewrites(&'a bald_code_rewrite::LandingPads),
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
    use bald_input_cache_patch::PatchMode;

    anyhow::ensure!(
        plan.files.iter().all(|file| file.route_changes.is_empty()),
        "unverified relocation route change"
    );
    anyhow::ensure!(
        plan.files
            .iter()
            .all(|file| file.protected_tails.is_empty()),
        "unproven synthetic code tail"
    );
    loader::check(map, plan)?;
    let mut destinations = Vec::<Range<usize>>::new();
    let originals = code_writes(map, &plan.originals)?;
    let repairs = repair_writes(map, &plan.repairs, &mut destinations)?;
    let sites: Vec<_> = plan
        .code_rewrites
        .iter()
        .flat_map(|rewrite| {
            rewrite
                .sites
                .iter()
                .map(|&(offset, _)| bald_input_cache_patch::FieldWrite {
                    target: bald_input_cache_patch::FieldTarget::Section,
                    output_offset: offset,
                    width: 4,
                    value: 0,
                })
        })
        .collect();
    let post_writes = if !plan.code_rewrites.is_empty() {
        let (arch, executable) = patched_exec_ranges(map)?;
        let writes = validate_writes(map, &sites, true, false, &executable)?;
        for rewrite in &plan.code_rewrites {
            anyhow::ensure!(
                matches!(
                    (rewrite.kind, arch),
                    (bald_code_rewrite::Kind::X64, Arch::X86_64)
                        | (
                            bald_code_rewrite::Kind::Arm64,
                            Arch::Aarch64 | Arch::Aarch64Be
                        )
                ),
                "landing-pad architecture mismatch"
            );
        }
        writes
    } else {
        Vec::new()
    };
    let mut operations: Vec<_> = originals
        .iter()
        .cloned()
        .map(ValidatedPatchOperation::FieldWrite)
        .collect();
    // Read only when some section is patched past its size.
    let mut slotted: Option<Vec<Range<usize>>> = None;
    let mut check_slot = |slot: Range<usize>| -> Result<()> {
        if slotted.is_none() {
            slotted = Some(slotted_ranges(map)?);
        }
        check_slot(slotted.as_deref().unwrap_or_default(), &slot)
    };
    for patch_file in &plan.files {
        for section in &patch_file.secs {
            match &section.mode {
                PatchMode::Window { windows, zero_to } => {
                    let Some(output) = section_output(section.out_off, section.size, map.len())?
                    else {
                        continue;
                    };
                    let input_end = checked_end(
                        section.src_off,
                        output.len(),
                        patch_file.data.len(),
                        "patch input range",
                    )?;
                    let slot = section_slot(output, *zero_to, map.len())?;
                    if slot.end > output.end {
                        check_slot(slot.as_range())?;
                    }
                    if !slot.is_empty() {
                        destinations.push(slot.as_range());
                    }
                    let mut previous_end = 0usize;
                    let mut validated_windows = Vec::with_capacity(windows.len());
                    for window in windows {
                        if window.start < previous_end
                            || window.end < window.start
                            || window.end > output.len()
                        {
                            anyhow::bail!(
                                "patch relocation windows overlap or exceed their section"
                            );
                        }
                        previous_end = window.end;
                        validated_windows.push(ValidatedRange {
                            start: output.start + window.start,
                            end: output.start + window.end,
                        });
                    }
                    operations.push(ValidatedPatchOperation::Window(ValidatedWindowPatch {
                        output,
                        input: &patch_file.data[section.src_off..input_end],
                        windows: validated_windows,
                        slot,
                    }));
                }
                PatchMode::Gaps { copies, zero_to } => {
                    let Some(output) = section_output(section.out_off, section.size, map.len())?
                    else {
                        continue;
                    };
                    let slot = section_slot(output, *zero_to, map.len())?;
                    if slot.end > output.end {
                        check_slot(slot.as_range())?;
                    }
                    if !slot.is_empty() {
                        destinations.push(slot.as_range());
                    }
                    let (mut previous_input, mut previous_output) = (0usize, 0usize);
                    let mut validated_copies = Vec::with_capacity(copies.len());
                    for copy in copies {
                        let len = copy
                            .input_end
                            .checked_sub(copy.input_start)
                            .context("patch gap copy has a reversed input range")?;
                        let copy_end =
                            checked_end(copy.output_start, len, output.len(), "gap copy")?;
                        if copy.input_start < previous_input || copy.output_start < previous_output
                        {
                            anyhow::bail!("patch gap copies overlap or are out of order");
                        }
                        (previous_input, previous_output) = (copy.input_end, copy_end);
                        let input_start = section
                            .src_off
                            .checked_add(copy.input_start)
                            .context("patch gap input offset overflows")?;
                        let input_end =
                            checked_end(input_start, len, patch_file.data.len(), "gap input")?;
                        validated_copies.push(ValidatedCopy {
                            output: ValidatedRange {
                                start: output.start + copy.output_start,
                                end: output.start + copy_end,
                            },
                            input: &patch_file.data[input_start..input_end],
                        });
                    }
                    operations.push(ValidatedPatchOperation::Gaps(ValidatedGapsPatch {
                        output,
                        copies: validated_copies,
                        slot,
                    }));
                }
                PatchMode::FieldWrites { writes } => {
                    for write in writes {
                        let width = usize::from(write.width);
                        if width == 0 || width > std::mem::size_of::<u64>() {
                            anyhow::bail!("invalid field repair width");
                        }
                        let start = usize::try_from(write.output_offset).map_err(|error| {
                            int_context(error, "field repair offset exceeds address space")
                        })?;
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
                    let output_offset = usize::try_from(output_offset).map_err(|error| {
                        int_context(error, "patch output offset exceeds address space")
                    })?;
                    let old_size = usize::try_from(section.size).map_err(|error| {
                        int_context(error, "old patch section size exceeds address space")
                    })?;
                    let new_size = usize::try_from(*new_size).map_err(|error| {
                        int_context(error, "new patch section size exceeds address space")
                    })?;
                    let slot = usize::try_from(*slot).map_err(|error| {
                        int_context(error, "patch slot size exceeds address space")
                    })?;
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
                    check_slot(output_offset..slot_end)?;
                    if slot > 0 {
                        destinations.push(output_offset..slot_end);
                    }
                    let mut writes = Vec::with_capacity(transplants.len());
                    for transplant in transplants {
                        let width = match transplant.reloc {
                            PatchReloc::Fixed(width @ (1 | 2 | 4 | 8))
                            | PatchReloc::Pc(width @ (2 | 4 | 8))
                            | PatchReloc::Abs(width @ (2 | 4 | 8)) => usize::from(width),
                            PatchReloc::Branch26(_) => 4,
                            PatchReloc::Abs(_) | PatchReloc::Pc(_) | PatchReloc::Fixed(_) => {
                                anyhow::bail!("invalid relocation transplant width")
                            }
                        };
                        let old_offset =
                            usize::try_from(transplant.old_offset).map_err(|error| {
                                int_context(error, "old transplant offset exceeds address space")
                            })?;
                        let new_offset =
                            usize::try_from(transplant.new_offset).map_err(|error| {
                                int_context(error, "new transplant offset exceeds address space")
                            })?;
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
                            &originals,
                            output_offset,
                            old_offset,
                            new_offset,
                            (transplant.reloc, width),
                            &patch_file.data
                                [section.src_off + new_offset..section.src_off + new_end],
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
            let start = usize::try_from(descriptor.output_offset).map_err(|error| {
                int_context(error, "build-id descriptor offset exceeds address space")
            })?;
            let len = usize::try_from(descriptor.len)
                .map_err(|e| int_context(e, "build-id length exceeds address space"))?;
            if len == 0
                || (len > bald_layout_types::BUILD_ID_LEN
                    && len != bald_layout_types::SHA256_BUILD_ID_LEN)
            {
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
    if let Some(id) = build_id {
        anyhow::ensure!(
            originals
                .iter()
                .chain(&repairs)
                .chain(&post_writes)
                .all(|write| {
                    let range = write.output();
                    range.end() <= id.start || range.start >= id.end()
                }),
            "code repair overlaps the build-id"
        );
    }
    operations.extend(repairs.into_iter().map(ValidatedPatchOperation::FieldWrite));
    operations.extend(
        plan.code_rewrites
            .iter()
            .map(|rewrite| ValidatedPatchOperation::CodeRewrites(rewrite)),
    );
    Ok(ValidatedPatchPlan {
        operations,
        build_id,
    })
}

/// Validate a placed section once, before mode-specific input checks.
fn section_output(offset: Option<u64>, size: u64, limit: usize) -> Result<Option<ValidatedRange>> {
    let Some(offset) = offset else {
        return Ok(None);
    };
    let start = usize::try_from(offset)
        .map_err(|e| int_context(e, "patch output offset exceeds address space"))?;
    let size = usize::try_from(size)
        .map_err(|e| int_context(e, "patch section size exceeds address space"))?;
    let end = checked_end(start, size, limit, "patch output range")?;
    Ok(Some(ValidatedRange { start, end }))
}

/// A same-size patch owns its contents and any previously reserved tail.
fn section_slot(output: ValidatedRange, zero_to: u64, limit: usize) -> Result<ValidatedRange> {
    let zero_to = usize::try_from(zero_to)
        .map_err(|e| int_context(e, "patch slot size exceeds address space"))?;
    let end = checked_end(
        output.start,
        output.len().max(zero_to),
        limit,
        "patch slot range",
    )?;
    Ok(ValidatedRange {
        start: output.start,
        end,
    })
}

fn checked_end(start: usize, len: usize, limit: usize, label: &str) -> Result<usize> {
    start
        .checked_add(len)
        .filter(|&end| end <= limit)
        .with_context(|| format!("{label} out of bounds"))
}

#[inline]
fn repair_writes(
    map: &[u8],
    writes: &[bald_input_cache_patch::FieldWrite],
    destinations: &mut Vec<Range<usize>>,
) -> Result<Vec<ValidatedWrite>> {
    if writes
        .iter()
        .all(|write| write.target == bald_input_cache_patch::FieldTarget::Section)
    {
        return code_writes(map, writes);
    }
    name_repairs(map, writes, destinations)
}
#[inline(never)]
fn name_repairs(
    map: &[u8],
    writes: &[bald_input_cache_patch::FieldWrite],
    destinations: &mut Vec<Range<usize>>,
) -> Result<Vec<ValidatedWrite>> {
    let (names, code): (Vec<_>, Vec<_>) = writes
        .iter()
        .copied()
        .partition(|write| write.target == bald_input_cache_patch::FieldTarget::SymbolName);
    let mut repairs = code_writes(map, &code)?;
    let strings = code_writes_inner(map, &names, false, true)?;
    destinations.extend(strings.iter().map(|write| write.output.as_range()));
    repairs.extend(strings);
    Ok(repairs)
}
fn code_writes(
    map: &[u8],
    writes: &[bald_input_cache_patch::FieldWrite],
) -> Result<Vec<ValidatedWrite>> {
    code_writes_inner(map, writes, false, false)
}
fn code_writes_inner(
    map: &[u8],
    writes: &[bald_input_cache_patch::FieldWrite],
    overlaps: bool,
    strings: bool,
) -> Result<Vec<ValidatedWrite>> {
    if writes.is_empty() {
        return Ok(Vec::new());
    }
    let executable = if strings {
        let (_, sections) = section_table(map)?;
        sections
            .iter()
            .filter(|section| {
                section.sh_type == bald_elf_types::SHT_STRTAB
                    && section.sh_flags & bald_elf_types::SHF_ALLOC == 0
                    && sections.iter().any(|symtab| {
                        symtab.sh_type == bald_elf_types::SHT_SYMTAB
                            && sections.get(symtab.sh_link as usize).is_some_and(|linked| {
                                linked.sh_offset == section.sh_offset
                                    && linked.sh_size == section.sh_size
                            })
                    })
            })
            .map(|section| {
                let start = usize::try_from(section.sh_offset)?;
                let end = usize::try_from(section.sh_size)?
                    .checked_add(start)
                    .context("string table overflow")?;
                Ok((start, end))
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        patched_exec_ranges(map)?.1
    };
    validate_writes(map, writes, overlaps, strings, &executable)
}

fn validate_writes(
    map: &[u8],
    writes: &[bald_input_cache_patch::FieldWrite],
    overlaps: bool,
    strings: bool,
    executable: &[(usize, usize)],
) -> Result<Vec<ValidatedWrite>> {
    let mut result = Vec::with_capacity(writes.len());
    for write in writes {
        let width = usize::from(write.width);
        anyhow::ensure!(
            (write.target == bald_input_cache_patch::FieldTarget::SymbolName) == strings,
            "repair target does not match its validation context"
        );
        anyhow::ensure!(
            (1..=8).contains(&width) && (!strings || width == 1),
            "invalid repair width"
        );
        let start = usize::try_from(write.output_offset)
            .map_err(|e| int_context(e, "code repair offset exceeds address space"))?;
        let end = checked_end(start, width, map.len(), "code repair")?;
        anyhow::ensure!(
            executable.iter().any(|&(a, b)| a <= start && end <= b),
            "code repair exceeds executable sections"
        );
        result.push(ValidatedWrite {
            output: ValidatedRange { start, end },
            bytes: write.value.to_le_bytes(),
        });
    }
    result.sort_unstable_by_key(|write| write.output.start);
    result.dedup_by(|a, b| {
        a.output.start == b.output.start && a.output.end == b.output.end && a.bytes == b.bytes
    });
    anyhow::ensure!(
        overlaps
            || result
                .windows(2)
                .all(|pair| pair[0].output.end() <= pair[1].output.start),
        "code repairs overlap"
    );
    Ok(result)
}

fn compile_transplant(
    map: &[u8],
    originals: &[ValidatedWrite],
    output_offset: usize,
    old_offset: usize,
    new_offset: usize,
    reloc: (bald_input_patch_relocs::PatchReloc, usize),
    input: &[u8],
) -> Result<ValidatedWrite> {
    use bald_input_patch_relocs::PatchReloc;
    let (kind, width) = reloc;

    let start = output_offset
        .checked_add(old_offset)
        .context("transplant output offset overflows")?;
    let end = start
        .checked_add(width)
        .context("old transplant range overflows")?;
    let source = map
        .get(start..end)
        .context("old transplant range exceeds output")?;
    let mut restored = [0; 8];
    anyhow::ensure!(width <= restored.len(), "invalid transplant width");
    restored[..width].copy_from_slice(source);
    let first = originals.partition_point(|write| write.output.end() <= start);
    for write in originals[first..]
        .iter()
        .take_while(|write| write.output.start < end)
    {
        let a = start.max(write.output.start);
        let b = end.min(write.output.end());
        restored[a - start..b - start]
            .copy_from_slice(&write.bytes()[a - write.output.start..b - write.output.start]);
    }
    let old = &restored[..width];
    let delta = i64::try_from(old_offset)
        .map_err(|e| int_context(e, "old transplant offset exceeds i64"))?
        - i64::try_from(new_offset)
            .map_err(|e| int_context(e, "new transplant offset exceeds i64"))?;
    if matches!(kind, PatchReloc::Fixed(_) | PatchReloc::Branch26(_)) {
        anyhow::ensure!(old_offset == new_offset, "fixed relocation window moved");
    }
    let big = map.get(5) == Some(&ELFDATA2MSB);
    let value = match kind {
        PatchReloc::Branch26(call) => {
            let machine = if big { [0, 183] } else { [183, 0] };
            anyhow::ensure!(
                map.get(18..20) == Some(&machine),
                "branch transplant requires AArch64"
            );
            let expected = if call { 0x9400_0000 } else { 0x1400_0000 };
            let old =
                u32::from_le_bytes(old.try_into().context("invalid branch transplant width")?);
            let new = u32::from_le_bytes(input.try_into().context("invalid branch input width")?);
            anyhow::ensure!(
                old & 0xfc00_0000 == expected && new & 0xfc00_0000 == expected,
                "branch transplant opcode changed or was relaxed"
            );
            u64::from(old)
        }
        PatchReloc::Pc(2) => {
            let bytes: [u8; 2] = old.try_into().context("invalid PC16 transplant width")?;
            let old = if big {
                i16::from_be_bytes(bytes)
            } else {
                i16::from_le_bytes(bytes)
            };
            let adjusted = i64::from(old) + delta;
            u64::from(
                i16::try_from(adjusted)
                    .map_err(|e| int_context(e, "transplanted PC16 out of range"))?
                    .cast_unsigned(),
            )
        }
        PatchReloc::Pc(4) => {
            let bytes: [u8; 4] = old.try_into().context("invalid PC32 transplant width")?;
            let old = if big {
                i32::from_be_bytes(bytes)
            } else {
                i32::from_le_bytes(bytes)
            };
            let adjusted = i64::from(old) + delta;
            u64::from(
                i32::try_from(adjusted)
                    .map_err(|e| int_context(e, "transplanted PC32 out of range"))?
                    .cast_unsigned(),
            )
        }
        PatchReloc::Pc(8) => {
            let bytes: [u8; 8] = old.try_into().context("invalid PC64 transplant width")?;
            let old = if big {
                i64::from_be_bytes(bytes)
            } else {
                i64::from_le_bytes(bytes)
            };
            old.wrapping_add(delta).cast_unsigned()
        }
        PatchReloc::Abs(2 | 4 | 8) | PatchReloc::Fixed(1 | 2 | 4 | 8) => {
            let mut bytes = [0u8; 8];
            bytes[..width].copy_from_slice(old);
            u64::from_le_bytes(bytes)
        }
        PatchReloc::Abs(_) | PatchReloc::Pc(_) | PatchReloc::Fixed(_) => {
            anyhow::bail!("invalid relocation transplant width")
        }
    };
    let output_start = output_offset
        .checked_add(new_offset)
        .context("new transplant output offset overflows")?;
    let output_end = output_start
        .checked_add(width)
        .context("new transplant output range overflows")?;
    let mut bytes = value.to_le_bytes();
    if big && matches!(kind, PatchReloc::Pc(_)) {
        bytes[..width].reverse();
    }
    Ok(ValidatedWrite {
        output: ValidatedRange {
            start: output_start,
            end: output_end,
        },
        bytes,
    })
}
