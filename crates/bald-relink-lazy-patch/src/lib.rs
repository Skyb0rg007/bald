//! Prove a bounded static-data edit against cold placements and the full ledger.
use bald_args_elf::LinkArgs;
use bald_fast_relink_plan::{CacheUpdatePlan, FastRelinkMiss, ForeignChanges, ForeignVerdict};
use bald_input_cache_state::{CacheCommit, CacheRead};
use bald_input_fingerprint::probe_hash;
use bald_relink_lazy_layout::shape::{Copy, build, static_image};
use std::ops::Range;
use std::path::Path;

pub enum Proved {
    Null(CacheUpdatePlan),
    Patch(Box<Patch>),
}
pub struct Patch {
    changes: ForeignChanges,
    inputs: Vec<Vec<u8>>,
    copies: Vec<Vec<Copy>>,
}

#[inline]
pub fn prepare(
    cache: CacheRead<'_>,
    args: &LinkArgs<'_, '_>,
) -> Option<Result<Proved, FastRelinkMiss>> {
    if !cache.recovery()?.lazy {
        return None;
    }
    Some(prove(cache, args))
}
#[cold]
fn prove(cache: CacheRead<'_>, args: &LinkArgs<'_, '_>) -> Result<Proved, FastRelinkMiss> {
    let reject = FastRelinkMiss::PatchProofFailed;
    if args.elf.layout.build_id.is_some()
        || args.elf.layout.content.zero_to_bss
        || args.elf.optimization.balanced_order.enabled()
        || args.elf.layout.section_order != bald_args_elf::SectionOrder::Input
    {
        return Err(reject);
    }
    let loaded = cache.loaded().ok_or(reject)?;
    let blueprint = bald_relink_lazy_layout::codec::load(
        cache.cache_path().ok_or(reject)?,
        loaded.generation,
        loaded.args_hash,
    )
    .ok_or(reject)?;
    let mut changes = match bald_fast_relink_cache::foreign_relink(
        cache,
        &|| bald_fast_relink_probe::direct_input_paths(&args.common.inputs).collect(),
        None,
    ) {
        ForeignVerdict::Full(reason) => return Err(reason),
        ForeignVerdict::Null(plan) => return Ok(Proved::Null(plan)),
        ForeignVerdict::Changed(changes) => changes,
    };
    if changes.files.is_empty()
        || changes.files.len() > 128
        || changes.churn.is_some()
        || changes.cache.rename.is_some()
    {
        return Err(reject);
    }
    let mut inputs = Vec::new();
    let mut copies = Vec::new();
    for file in &mut changes.files {
        let record = blueprint.records.get(&file.path).ok_or(reject)?;
        if file.data.len() as u64 != record.size || file.data.len() > 4 << 20 {
            return Err(reject);
        }
        // The writer consumes this private generation, not a later mmap view.
        let data = file.data.to_vec();
        if probe_hash(&data) != file.content_hash {
            return Err(reject);
        }
        let shape = build(&data, &record.jobs).ok_or(reject)?;
        if shape.hash != record.hash || shape.copies.is_empty() {
            return Err(reject);
        }
        file.verified_time.ok_or(reject)?;
        copies.push(shape.copies);
        inputs.push(data);
    }
    Ok(Proved::Patch(Box::new(Patch {
        changes,
        inputs,
        copies,
    })))
}

impl Patch {
    pub fn warnings(&self) -> &[String] {
        &self.changes.cache.warnings
    }
    pub fn apply(
        self,
        cache: CacheCommit<'_>,
        output: &Path,
        transaction: &bald_output_io::OutputTransaction,
    ) -> anyhow::Result<()> {
        for file in &self.changes.files {
            if let Some(expected) = file.read_time {
                let metadata = std::fs::metadata(&file.path)?;
                anyhow::ensure!(
                    metadata.is_file()
                        && metadata.len() == file.data.len() as u64
                        && bald_input_name::note_time(&metadata) == expected,
                    "lazy patch input generation moved"
                );
            }
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(output)?;
        // SAFETY: as for the normal patcher, this is the proved linker output.
        let mut image = unsafe { memmap2::MmapMut::map_mut(&file)? };
        anyhow::ensure!(
            static_image(&image),
            "lazy patch needs a static x86-64 output"
        );
        let view = bald_elf64_view::Elf64View::parse(&image)?;
        let allowed: Vec<Range<usize>> = (0..view.section_count())
            .filter_map(|i| bald_relink_lazy_layout::shape::isolated_data(view, &image, i))
            .collect();
        let mut dirty = Vec::new();
        for (data, copies) in self.inputs.iter().zip(&self.copies) {
            for copy in copies {
                anyhow::ensure!(
                    data.get(copy.source.clone()).is_some(),
                    "lazy input copy outside source"
                );
                let start = usize::try_from(copy.output)?;
                let end = start
                    .checked_add(copy.source.len())
                    .ok_or_else(|| anyhow::anyhow!("lazy output overflow"))?;
                anyhow::ensure!(
                    allowed.iter().any(|r| start >= r.start && end <= r.end),
                    "lazy copy outside writable output data"
                );
                dirty.push(start..end);
            }
        }
        dirty.sort_unstable_by_key(|r| r.start);
        anyhow::ensure!(
            dirty.windows(2).all(|r| r[0].end <= r[1].start),
            "overlapping lazy writes"
        );
        bald_output_io::stage_for_patch(
            output,
            &file,
            transaction,
            bald_output_io::OutputMode::Executable,
        )?;
        for (data, copies) in self.inputs.iter().zip(&self.copies) {
            for copy in copies {
                let start = usize::try_from(copy.output)?;
                image[start..start + copy.source.len()].copy_from_slice(&data[copy.source.clone()]);
            }
        }
        drop(image);
        drop(file);
        transaction.publish()?;
        if let Some(digests) = bald_input_cache_state::output_digests(cache.read()) {
            digests.require();
        }
        bald_fast_relink_commit::commit_foreign(cache, &self.changes, &dirty);
        bald_input_cache_state::set_recent_fast_relink_best_effort(cache, true);
        Ok(())
    }
}
