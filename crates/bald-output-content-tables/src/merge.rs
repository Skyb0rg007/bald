use anyhow::Result;
use bald_address_domains::FileOffset;
use bald_elf_types::SHF_COMPRESSED;
use bald_error::InternalErrorExt as _;
use bald_error::implementation::integer_context as int_context;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::{FragMap, MergeFrag, OutputSection};
use bald_output_bytes::copy_bytes;
use bald_parallel_write::SharedMut;
use rayon::prelude::*;

pub fn write_discovered(
    output: SharedMut<'_, u8>,
    files: &[FileRef],
    merge_inputs: &[InputSectionId],
    merge: &[FragMap<'_>],
    outsecs: &[OutputSection],
) -> Result<()> {
    let validated = validate_discovered(output.len(), files, merge_inputs, merge, outsecs)?;
    let inputs: Vec<(&InputSectionId, &FragMap)> = merge_inputs
        .iter()
        .zip(merge.iter())
        .filter(|(_, fragments)| {
            outsecs[fragments.outsec].flags & SHF_COMPRESSED == 0
                && fragments.owns_fragments()
                && fragments.fragments().iter().any(|fragment| fragment.owned)
        })
        .collect();
    let fragment_count = inputs
        .iter()
        .map(|(_, fragments)| fragments.fragments().len())
        .sum::<usize>();
    let write_chunk =
        bald_performance_policy::merge::PRODUCTION.discovered_write_chunk(fragment_count);
    let write_input = |(section, fragments): &(&InputSectionId, &FragMap),
                       chunk_fragments: Option<usize>|
     -> Result<()> {
        let output_section = &outsecs[fragments.outsec];
        let data = files[section.file().index()].section_bytes(section.section().index())?;
        let write_fragments = |items: &[MergeFrag]| {
            for fragment in items {
                if !fragment.owned {
                    continue;
                }
                let offset =
                    validated.offset(output_section.offset.get()) + fragment.out_off as usize;
                let input_start = fragment.in_off as usize;
                let len = fragment.len as usize;
                // SAFETY: owned fragments have unique assigned ranges and
                // preflight proved every destination range is in bounds.
                let destination = unsafe { output.range(offset..offset + len) };
                copy_bytes(destination, &data[input_start..input_start + len]);
            }
        };
        if let Some(chunk_fragments) = chunk_fragments
            && fragments.fragments().len() > chunk_fragments * 2
        {
            fragments
                .fragments()
                .par_chunks(chunk_fragments)
                .for_each(write_fragments);
        } else {
            write_fragments(fragments.fragments());
        }
        Ok(())
    };
    if write_chunk.is_none() {
        inputs.iter().try_for_each(|input| write_input(input, None))
    } else {
        inputs
            .par_iter()
            .try_for_each(|input| write_input(input, write_chunk))
    }
}

fn validate_discovered(
    output_len: usize,
    files: &[FileRef<'_>],
    merge_inputs: &[InputSectionId],
    merge: &[FragMap<'_>],
    outsecs: &[OutputSection],
) -> Result<ValidatedMergeOutput> {
    if merge_inputs.len() != merge.len() {
        return Err(bald_error::internal(
            "internal error: merge inputs and fragment maps differ in length",
        ));
    }
    let output_len = u64::try_from(output_len)
        .map_err(|e| int_context(e, "output image exceeds 64-bit offsets"))?;
    merge_inputs
        .par_iter()
        .zip(merge.par_iter())
        .try_for_each(|(&section, fragments)| -> Result<()> {
            let section_index = fragments.outsec.index();
            let output_section = outsecs.get(section_index).with_internal_context(|| {
                format!(
                    "internal error: merge fragments reference missing output section {section_index}"
                )
            })?;
            if output_section.flags & SHF_COMPRESSED != 0
                || !fragments.owns_fragments()
                || !fragments.fragments().iter().any(|fragment| fragment.owned)
            {
                return Ok(());
            }
            let section_end = output_section
                .offset
                .checked_add(output_section.size)
                .internal_context("internal error: merge output-section range overflows")?;
            if section_end > FileOffset::new(output_len) {
                return Err(bald_error::internal(
                    "internal error: merge output section extends past the output image",
                ));
            }
            let object = files.get(section.file().index()).with_internal_context(|| {
                format!(
                    "internal error: merge fragments reference missing input file {}",
                    section.file().index()
                )
            })?;
            let data = object.section_bytes(section.section().index())?;
            let input_len =
                u64::try_from(data.len()).map_err(|e| int_context(e, "merge input section is too large"))?;
            for fragment in fragments
                .fragments()
                .iter()
                .filter(|fragment| fragment.owned)
            {
                let input_end = u64::from(fragment.in_off)
                    .checked_add(u64::from(fragment.len))
                    .internal_context("internal error: merge input-fragment range overflows")?;
                let output_end = u64::from(fragment.out_off)
                    .checked_add(u64::from(fragment.len))
                    .internal_context("internal error: merge output-fragment range overflows")?;
                if input_end > input_len {
                    return Err(bald_error::internal(
                        "internal error: merge fragment extends past its input section",
                    ));
                }
                if output_end > output_section.size {
                    return Err(bald_error::internal(
                        "internal error: merge fragment extends past its output section",
                    ));
                }
            }
            Ok(())
        })?;
    Ok(ValidatedMergeOutput {
        len: output_len as usize,
    })
}

struct ValidatedMergeOutput {
    len: usize,
}

impl ValidatedMergeOutput {
    #[inline]
    fn offset(&self, offset: u64) -> usize {
        debug_assert!(offset <= self.len as u64);
        offset as usize
    }
}

/// Whether independent retained merge fragments can overlap input copying.
pub fn overlap_retained(
    groups: &[bald_layout_merge_types::MergeWriteGroup<'_>],
    reused: bool,
    prepared: bool,
    retained_bytes: u64,
    output_len: usize,
) -> bool {
    let writes = groups.iter().map(|group| group.writes().len()).sum();
    bald_output_policy::output::PRODUCTION.overlap_merge(
        reused,
        prepared,
        retained_bytes,
        output_len,
        writes,
    )
}
