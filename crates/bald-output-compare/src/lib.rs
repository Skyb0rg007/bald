//! An optional bounded scratch writer; ordinary copy functions stay separate.
pub mod scratch;
use anyhow::Result;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR};
use bald_input_types::FileRef;
use bald_output_apply_types::{Job, JobGap, JobSpan, RelocationLayout, prefetch_job_source};
use bald_parallel_write::SharedMut;
use bald_resolve_types::Resolution;
use rayon::prelude::*;
use std::sync::Mutex;

pub struct Context<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub layout: RelocationLayout<'a, 'link>,
    pub reuse: Option<&'a bald_elf_reuse::Reuse>,
}

impl Context<'_, '_> {
    fn render(&self, job: &Job, destination: &mut [u8], limit: usize) -> Result<bool> {
        let object = self.files[job.section.file().index()];
        let index = job.section.section().index();
        let large = destination.len() > limit;
        if large && (self.reuse.is_some() || object.relocation_count(index) != 0) {
            // Leave lazy CREL decoding to the canonical scratch reader. Do not
            // retain a large debug relocation table to decide it is nonempty.
            return Ok(false);
        }
        let source = object.section_bytes(index)?;
        let relaxed = self.layout.deletions.relaxed(job.section, source);
        if destination.len() != relaxed.len() {
            anyhow::bail!("copy-job length differs from relaxed section");
        }
        // Relocation-free contributions need no scratch rendering. Validate
        // even a zero-count lazy table, then compare exact relaxed bytes.
        // Cache sessions still execute their normal replay/recording path.
        if self.reuse.is_none()
            && object.relocation_count(index) == 0
            && object.relas_scratch(index)?.is_empty()
            && bald_layout_placement::legacy::Array::for_section(
                object,
                index,
                &self.layout.outsecs[self.layout.placements[job.section.file().index()][index]
                    .out_sec
                    .output_index()]
                .name,
            )?
            .is_none()
            && destination == relaxed.as_ref()
        {
            return Ok(true);
        }
        if large {
            return Ok(false);
        }
        scratch::update_bounded(destination, limit, |buffer| {
            let identity = self
                .reuse
                .and_then(|r| r.key(job, source, &relaxed, self.layout, self.resolution));
            if let Some((reuse, identity)) = self.reuse.zip(identity)
                && reuse.replay(
                    job,
                    identity,
                    buffer,
                    self.layout,
                    !object.relas_for(index)?.is_empty(),
                )
            {
                return Ok(());
            }
            bald_output_bytes::copy_bytes(buffer, &relaxed);
            bald_output_apply::apply_relocations(
                job,
                buffer,
                object,
                self.resolution,
                &self.layout,
                source,
            )?;
            let placement = self.layout.placements[job.section.file().index()][index];
            let output = &self.layout.outsecs[placement.out_sec.output_index()];
            if let Some(array) =
                bald_layout_placement::legacy::Array::for_section(object, index, &output.name)?
            {
                array.reverse(buffer);
            }
            if let Some((reuse, identity)) = self.reuse.zip(identity) {
                reuse.session.record(identity, buffer);
            }
            Ok(())
        })
    }
}

fn fill(bytes: &mut [u8], code: Option<Arch>, at: usize, lld: bool) -> Result<()> {
    let materialize = |bytes: &mut [u8]| match code {
        Some(arch) => bald_elf_code_fill::code_fill_for(arch, lld, bytes, at as u64),
        None => bytes.fill(0),
    };
    if !scratch::update(bytes, |buffer| {
        materialize(buffer);
        Ok(())
    })? {
        materialize(bytes);
    }
    Ok(())
}

/// # Safety
/// Jobs/spans/gaps must have passed the ordinary copy preflight: every job's
/// output length equals its relaxed input, and output/gap ranges are in bounds
/// and disjoint. The fallback receives only those same validated jobs/gaps.
pub unsafe fn run<F>(
    context: &Context<'_, '_>,
    plan: (&[Job], &[JobSpan], &[JobGap]),
    output: SharedMut<'_, u8>,
    error: &Mutex<Option<anyhow::Error>>,
    fallback: F,
) where
    F: Fn(&Job, (JobGap, Option<Arch>)) + Sync,
{
    let (all_jobs, spans, gaps) = plan;
    // Eight 1MiB buffers fit in half of the selected class's smallest LLC.
    // Only large reused images have enough debug content to amortize them.
    // The existing routing retains fresh, partial-affinity and wider hosts.
    let metadata_limit = if context.reuse.is_none()
        && output.len() >= 1 << 30
        && rayon::current_num_threads() == 8
        && bald_output_compare_policy::enabled(output.len(), true)
    {
        scratch::METADATA_LIMIT
    } else {
        scratch::LIMIT
    };

    spans.par_iter().for_each(|span| {
        let section = &context.layout.outsecs[span.output_section.index()];
        let code = (section.flags & SHF_EXECINSTR != 0).then_some(context.layout.arch);
        let limit = if section.flags & SHF_ALLOC == 0 {
            metadata_limit
        } else {
            scratch::LIMIT
        };

        let range = span.range();
        let jobs = &all_jobs[range.clone()];
        jobs.par_iter().enumerate().for_each(|(index, job)| {
            prefetch_job_source(context.files, jobs, index, true);
            let gap = gaps[range.start + index];
            let start = job.output.start();
            let end = job.output.end();
            let result = (|| -> Result<bool> {
                // SAFETY: caller proved disjoint in-bounds ownership and lengths.
                if !context.render(job, unsafe { output.range(start..end) }, limit)? {
                    return Ok(false);
                }
                // SAFETY: each validated gap belongs exclusively to this job.
                unsafe {
                    if gap.leading() > 0 {
                        fill(
                            output.range(start - gap.leading()..start),
                            code,
                            start - gap.leading(),
                            context.layout.lld,
                        )?;
                    }
                    if gap.trailing() > 0 {
                        fill(
                            output.range(end..end + gap.trailing()),
                            code,
                            end,
                            context.layout.lld,
                        )?;
                    }
                }
                Ok(true)
            })();
            match result {
                Ok(true) => {}
                Ok(false) => fallback(job, (gap, code)),
                Err(value) => {
                    *error
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(value)
                }
            }
        });
    });
}

#[cfg(test)]
mod tests;
