use crate::manifest::FileCheck;
use crate::stat_sweep::{Candidate, CandidateKind};
use bald_fast_relink_plan::CacheMtimeRepair;
use bald_input_cache_format::{CacheEntryRecord, Loaded};
use bald_input_cache_io::read_stable_patch_candidate;
use bald_input_cache_patch::PatchFile;
use bald_input_fingerprint::probe_hash;
use bald_input_name::MetadataIdentity;
use bald_performance_policy::fast_relink::{InspectionRoute, PRODUCTION as FAST_RELINK_POLICY};

pub(crate) struct Inspection<P> {
    pub repairs: Vec<CacheMtimeRepair>,
    pub patch_files: Vec<P>,
}

impl<P> Default for Inspection<P> {
    fn default() -> Self {
        Self {
            repairs: Vec::new(),
            patch_files: Vec::new(),
        }
    }
}

/// What a changed input becomes: its cache check, new bytes, new content
/// hash and proven timestamp in; a patch, or `None` to refuse, out.
pub(crate) type Build<'a, P> =
    dyn Fn(&FileCheck<'_>, InputBytes, u64, Option<u64>) -> Option<P> + Sync + 'a;

/// How a proof reads changed inputs: at most `limit` bytes in all, and
/// mapped rather than copied when `map`.
#[derive(Clone, Copy)]
pub(crate) struct Reads {
    pub limit: u64,
    pub map: bool,
    /// The most changed files the proof takes.
    pub max_files: usize,
}

/// A changed input's bytes: read into memory, or mapped.
pub enum InputBytes {
    Read(Vec<u8>),
    Mapped(memmap2::Mmap),
}

impl std::ops::Deref for InputBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Read(bytes) => bytes,
            Self::Mapped(map) => map,
        }
    }
}

impl InputBytes {
    /// The bytes as a vector, copying a mapping.
    pub fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Read(bytes) => bytes,
            Self::Mapped(map) => map.to_vec(),
        }
    }

    /// The bytes for the rest of the process.
    pub fn leak(self) -> &'static [u8] {
        match self {
            Self::Read(bytes) => bytes.leak(),
            Self::Mapped(map) => Box::leak(Box::new(map)),
        }
    }
}

enum Inspected<P> {
    Repair(CacheMtimeRepair),
    Patch(P),
}

impl<P> Inspection<P> {
    fn push(&mut self, item: Inspected<P>) {
        match item {
            Inspected::Repair(repair) => self.repairs.push(repair),
            Inspected::Patch(patch_file) => self.patch_files.push(patch_file),
        }
    }
}

/// Read a candidate's bytes, through a stable file-handle read (which also
/// proves its timestamp) when the sweep observed its identity.
fn read_candidate(
    check: &FileCheck<'_>,
    observed: Option<MetadataIdentity>,
    reads: Reads,
) -> Option<(InputBytes, Option<u64>)> {
    if reads.map {
        return map_candidate(check.path, observed, reads.limit);
    }
    if let Some(observed) = observed {
        let (data, mtime_ns) = read_stable_patch_candidate(check.path, observed, reads.limit)?;
        Some((InputBytes::Read(data), Some(mtime_ns)))
    } else {
        Some((InputBytes::Read(std::fs::read(check.path).ok()?), None))
    }
}

/// Map a candidate as a full link maps its inputs. Its identity must be the
/// observed one, before and after mapping, which proves its timestamp as a
/// stable read does.
fn map_candidate(
    path: &str,
    observed: Option<MetadataIdentity>,
    limit: u64,
) -> Option<(InputBytes, Option<u64>)> {
    let file = std::fs::File::open(path).ok()?;
    let before = bald_input_cache_io::stat_file(&file)?;
    if before.size > limit || observed.is_some_and(|observed| observed != before) {
        return None;
    }
    // SAFETY: a read-only view of an input, as every link takes; a later
    // change to the file is a change to the link's inputs.
    let map = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    let after = bald_input_cache_io::stat_file(&file)?;
    if map.len() as u64 != before.size || after != before {
        return None;
    }
    Some((InputBytes::Mapped(map), observed.map(|_| after.mtime_ns)))
}

pub(crate) fn inspect<P: Send>(
    loaded: &Loaded<'_>,
    candidates: &[Candidate<'_, '_>],
    file_count: usize,
    positional_rename: bool,
    limit: Reads,
    build: &Build<'_, P>,
) -> Option<Inspection<P>> {
    if candidates.is_empty() {
        return Some(Inspection::default());
    }
    let bytes: u64 = candidates
        .iter()
        .map(|candidate| candidate.check.size)
        .sum();
    if bytes > limit.limit {
        return None;
    }
    match FAST_RELINK_POLICY.inspection_route(positional_rename, file_count, candidates.len()) {
        InspectionRoute::Serial => inspect_serial(loaded, candidates, limit, build),
        InspectionRoute::Parallel => inspect_parallel(loaded, candidates, limit, build),
        InspectionRoute::BulkRename => inspect_bulk_rename(loaded, candidates, limit, build),
    }
}

fn inspect_candidate<P>(
    loaded: &Loaded<'_>,
    candidate: &Candidate<'_, '_>,
    can_patch: bool,
    observed: Option<MetadataIdentity>,
    limit: Reads,
    build: &Build<'_, P>,
) -> Option<Inspected<P>> {
    let check = candidate.check;
    let (data, verified_mtime_ns) = read_candidate(check, observed, limit)?;
    let new_content_hash = probe_hash(&data);
    if candidate.kind == CandidateKind::SameSize {
        if data.len() as u64 != check.size {
            return None;
        }
        if new_content_hash == check.chash {
            return Some(Inspected::Repair(cache_repair(
                loaded,
                check,
                verified_mtime_ns,
            )));
        }
    }
    if !can_patch {
        return None;
    }
    let patch_file = build(check, data, new_content_hash, verified_mtime_ns)?;
    Some(Inspected::Patch(patch_file))
}

fn inspect_serial<P>(
    loaded: &Loaded<'_>,
    candidates: &[Candidate<'_, '_>],
    limit: Reads,
    build: &Build<'_, P>,
) -> Option<Inspection<P>> {
    let mut result = Inspection::default();
    for candidate in candidates {
        // If the sweep found more candidates than the measured patch ceiling,
        // inspect at most eight actual edits before falling back. Timestamp-
        // only rebuilds do not count against that early sample.
        let can_patch = FAST_RELINK_POLICY.can_patch_within(
            limit.max_files,
            candidates.len(),
            result.patch_files.len(),
        );
        result.push(inspect_candidate(
            loaded, candidate, can_patch, None, limit, build,
        )?);
    }
    Some(result)
}

fn inspect_parallel<P: Send>(
    loaded: &Loaded<'_>,
    candidates: &[Candidate<'_, '_>],
    limit: Reads,
    build: &Build<'_, P>,
) -> Option<Inspection<P>> {
    // Indexed collection preserves command-line order in the combined patch
    // plan. Option's parallel collector rejects the whole proof on one failure.
    use rayon::prelude::*;
    let stable_reads = FAST_RELINK_POLICY.stable_reads(candidates.len());
    let inspected: Option<Vec<Inspected<P>>> = candidates
        .par_iter()
        .map(|candidate| {
            inspect_candidate(
                loaded,
                candidate,
                true,
                stable_reads.then_some(candidate.observed).flatten(),
                limit,
                build,
            )
        })
        .collect();
    let mut result = Inspection::default();
    for item in inspected? {
        result.push(item);
    }
    Some(result)
}

fn inspect_bulk_rename<P: Send>(
    loaded: &Loaded<'_>,
    candidates: &[Candidate<'_, '_>],
    limit: Reads,
    build: &Build<'_, P>,
) -> Option<Inspection<P>> {
    // Rust-style path churn is the inverse of a bulk edit: hundreds of
    // identities move, but nearly every byte stream is unchanged. Classify
    // content first without building fingerprints; only changed files enter
    // the bounded patch proof.
    use rayon::prelude::*;
    enum RenameProbe {
        Repair(CacheMtimeRepair),
        Changed(usize, InputBytes, u64, Option<u64>),
    }
    let probed: Option<Vec<RenameProbe>> = candidates
        .par_iter()
        .enumerate()
        .map(|(index, candidate)| {
            let check = candidate.check;
            let (data, verified_mtime_ns) = read_candidate(check, candidate.observed, limit)?;
            let content_hash = probe_hash(&data);
            if candidate.kind == CandidateKind::SameSize
                && data.len() as u64 == check.size
                && content_hash == check.chash
            {
                Some(RenameProbe::Repair(cache_repair(
                    loaded,
                    check,
                    verified_mtime_ns,
                )))
            } else {
                Some(RenameProbe::Changed(
                    index,
                    data,
                    content_hash,
                    verified_mtime_ns,
                ))
            }
        })
        .collect();
    let probed = probed?;
    let mut result = Inspection::default();
    let mut changed = Vec::new();
    for item in probed {
        match item {
            RenameProbe::Repair(repair) => result.repairs.push(repair),
            RenameProbe::Changed(index, data, hash, mtime) => {
                changed.push((index, data, hash, mtime));
            }
        }
    }
    if changed.len() > limit.max_files {
        return None;
    }
    let built: Option<Vec<P>> = changed
        .into_par_iter()
        .map(|(index, data, hash, mtime)| build(candidates[index].check, data, hash, mtime))
        .collect();
    result.patch_files = built?;
    Some(result)
}

fn cache_repair(
    loaded: &Loaded<'_>,
    candidate: &FileCheck<'_>,
    verified_mtime_ns: Option<u64>,
) -> CacheMtimeRepair {
    CacheMtimeRepair {
        path: candidate.path.to_owned(),
        note_mtime_off: candidate.mtime_field_off,
        entry_mtime_off: candidate
            .renamed
            .then(|| loaded.index.get(candidate.cache_path.as_bytes()))
            .flatten()
            .and_then(|entry| CacheEntryRecord::mtime_field_offset(entry.entry_off)),
        verified_mtime_ns,
    }
}

pub(crate) fn build_patch_file(
    loaded: &Loaded<'_>,
    output: &[u8],
    candidate: &FileCheck<'_>,
    data: InputBytes,
    new_content_hash: u64,
    verified_mtime_ns: Option<u64>,
) -> Option<PatchFile> {
    let cached = loaded
        .index
        .get(candidate.cache_path.as_bytes())
        .and_then(|entry| {
            Some(bald_input_cache_patch::CachedPatch {
                entry_mtime_off: CacheEntryRecord::mtime_field_offset(entry.entry_off)?,
                patch: entry.patch,
                patch_file_off: entry.patch.as_ptr() as usize - loaded.base,
                incremental: loaded.incremental,
            })
        });
    bald_input_cache_patch::build_patch_file(
        cached,
        &bald_input_cache_patch::PatchCandidate {
            cache_path: candidate.cache_path,
            path: candidate.path,
            renamed: candidate.renamed,
            size: candidate.size,
            mtime_ns: candidate.mtime_ns,
            chash: candidate.chash,
            size_field_off: candidate.size_field_off,
            mtime_field_off: candidate.mtime_field_off,
            chash_field_off: candidate.chash_field_off,
            path_field_off: candidate.path_field_off,
        },
        data.into_vec(),
        new_content_hash,
        verified_mtime_ns,
        output,
    )
}
