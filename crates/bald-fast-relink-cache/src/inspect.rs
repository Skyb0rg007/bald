use crate::manifest::FileCheck;
use crate::stat_sweep::{Candidate, CandidateKind};
use bald_fast_relink_plan::CacheMtimeRepair;
use bald_input_cache_check::rewritten_blob_check;
use bald_input_cache_format::{CacheEntryRecord, Loaded};
use bald_input_cache_io::read_stable_patch_candidate;
use bald_input_cache_patch::{PatchFile, PatchMode, PatchSec, SymbolSizeCommit};
use bald_input_fingerprint::probe_hash;
use bald_input_name::{MetadataIdentity, NoteTime};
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
    dyn Fn(&FileCheck<'_>, InputBytes, u64, Option<NoteTime>) -> Option<P> + Sync + 'a;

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

/// Read a candidate's bytes through a stable file-handle read, which also
/// proves the timestamp the cache records beside what was read: against
/// the identity the sweep observed, or else the one seen before the read.
fn read_candidate(
    check: &FileCheck<'_>,
    observed: Option<MetadataIdentity>,
    reads: Reads,
) -> Option<(InputBytes, Option<NoteTime>)> {
    if reads.map {
        return map_candidate(check.path, observed, reads.limit);
    }
    let observed = match observed {
        Some(observed) => observed,
        None => bald_input_cache_io::stat_path(std::path::Path::new(check.path))?.1,
    };
    let (data, time) = read_stable_patch_candidate(check.path, observed, reads.limit)?;
    Some((InputBytes::Read(data), Some(time)))
}

/// Map a candidate as a full link maps its inputs. Its identity must be the
/// same (and the observed one, if any) before and after mapping, which
/// proves its timestamp as a stable read does: a later rewrite moves it.
fn map_candidate(
    path: &str,
    observed: Option<MetadataIdentity>,
    limit: u64,
) -> Option<(InputBytes, Option<NoteTime>)> {
    let file = std::fs::File::open(path).ok()?;
    let before = bald_input_cache_io::stat_file(&file)?;
    if before.size > limit || observed.is_some_and(|observed| observed != before) {
        return None;
    }
    // SAFETY: a read-only view of an input, as every link takes; a later
    // change to the file is a change to the link's inputs.
    let map = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    let (after, time) = bald_input_cache_io::stat_file_timed(&file)?;
    if map.len() as u64 != before.size || after != before {
        return None;
    }
    Some((InputBytes::Mapped(map), Some(time)))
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
    let (data, verified_time) = read_candidate(check, observed, limit)?;
    let new_content_hash = probe_hash(&data);
    if candidate.kind == CandidateKind::SameSize {
        if data.len() as u64 != check.size {
            return None;
        }
        if new_content_hash == check.chash {
            return Some(Inspected::Repair(cache_repair(
                loaded,
                check,
                verified_time,
            )));
        }
    }
    if !can_patch {
        return None;
    }
    let patch_file = build(check, data, new_content_hash, verified_time)?;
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
        Changed(usize, InputBytes, u64, Option<NoteTime>),
    }
    let probed: Option<Vec<RenameProbe>> = candidates
        .par_iter()
        .enumerate()
        .map(|(index, candidate)| {
            let check = candidate.check;
            let (data, verified_time) = read_candidate(check, candidate.observed, limit)?;
            let content_hash = probe_hash(&data);
            if candidate.kind == CandidateKind::SameSize
                && data.len() as u64 == check.size
                && content_hash == check.chash
            {
                Some(RenameProbe::Repair(cache_repair(
                    loaded,
                    check,
                    verified_time,
                )))
            } else {
                Some(RenameProbe::Changed(
                    index,
                    data,
                    content_hash,
                    verified_time,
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
    verified_time: Option<NoteTime>,
) -> CacheMtimeRepair {
    CacheMtimeRepair {
        path: candidate.path.to_owned(),
        note_mtime_off: candidate.mtime_field_off,
        entry_mtime_off: candidate
            .renamed
            .then(|| loaded.index.get(candidate.cache_path.as_bytes()))
            .flatten()
            .and_then(|entry| CacheEntryRecord::mtime_field_offset(entry.entry_off)),
        verified_time,
    }
}

pub(crate) fn build_patch_file(
    loaded: &Loaded<'_>,
    output: &[u8],
    candidate: &FileCheck<'_>,
    data: InputBytes,
    new_content_hash: u64,
    verified_time: Option<NoteTime>,
) -> Option<PatchFile> {
    let cached = loaded
        .index
        .get(candidate.cache_path.as_bytes())
        // A damaged blob is no blob: the input then gets a full link.
        .filter(|entry| entry.patch_intact())
        .and_then(|entry| {
            Some(bald_input_cache_patch::CachedPatch {
                entry_mtime_off: CacheEntryRecord::mtime_field_offset(entry.entry_off)?,
                patch: entry.patch,
                patch_file_off: entry.patch.as_ptr() as usize - loaded.base,
                incremental: loaded.incremental,
            })
        });
    let blob = cached
        .as_ref()
        .map(|cached| (cached.patch, cached.patch_file_off));
    let mut file = bald_input_cache_patch::build_patch_file(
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
        verified_time,
        output,
    )?;
    let (blob, blob_offset) = blob?;
    file.new_patch_check = patch_fields(&file.symsize_commits, &file.secs, |writes| {
        rewritten_blob_check(blob, blob_offset, writes)
    })?;
    Some(file)
}

/// Hand `with` every cache-field write a commit of these makes inside the
/// patch blob, as (file offset, bytes).
pub fn patch_fields<R>(
    symsize_commits: &[SymbolSizeCommit],
    secs: &[PatchSec],
    with: impl FnOnce(&mut dyn Iterator<Item = (usize, &[u8])>) -> R,
) -> R {
    let sizes: Vec<[u8; 4]> = symsize_commits
        .iter()
        .map(|c| c.size.to_le_bytes())
        .collect();
    let hashes: Vec<_> = secs
        .iter()
        .flat_map(|s| {
            [
                s.sechash_field_off
                    .map(|o| (o, s.new_sechash.to_le_bytes())),
                s.winhash_field_off
                    .map(|o| (o, s.new_winhash.to_le_bytes())),
            ]
        })
        .flatten()
        .collect();
    let snapshots = secs.iter().filter_map(|s| match &s.mode {
        PatchMode::Resize {
            snapshot_file_off,
            new_rela,
            ..
        } => Some((*snapshot_file_off, &new_rela[..])),
        _ => None,
    });
    let mut writes = (symsize_commits.iter().zip(&sizes))
        .map(|(c, size)| (c.cache_offset, &size[..]))
        .chain(hashes.iter().map(|(o, h)| (*o, &h[..])))
        .chain(snapshots);
    with(&mut writes)
}

#[cfg(test)]
mod tests {
    use super::{FileCheck, Reads, read_candidate};
    use bald_input_name::note_time;

    /// A changed input's bytes come with the times they were read under,
    /// whether or not the sweep observed the file: the cache records those,
    /// not the file's at commit, which a rewrite since may have moved.
    #[test]
    fn candidate_reads_prove_their_times() {
        let path = std::env::temp_dir().join(format!(
            "bald-candidate-read-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, b"AAAA").unwrap();
        // Past the racy window, whose reads record no stamp.
        std::thread::sleep(std::time::Duration::from_millis(60));
        let read_time = note_time(&std::fs::metadata(&path).unwrap());
        let name = path.to_str().unwrap();
        let check = FileCheck {
            cache_path: name,
            path: name,
            renamed: false,
            size: 4,
            mtime_ns: 0,
            stamp: 0,
            chash: 0,
            size_field_off: 0,
            mtime_field_off: 0,
            chash_field_off: 0,
            path_field_off: 0,
        };
        for map in [false, true] {
            let reads = Reads {
                limit: 1 << 20,
                map,
                max_files: 1,
            };
            let (data, time) = read_candidate(&check, None, reads).unwrap();
            assert_eq!(&*data, b"AAAA", "map={map}");
            assert_eq!(time, Some(read_time), "map={map}");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(&path, b"BBBB").unwrap();
        assert_ne!(note_time(&std::fs::metadata(&path).unwrap()), read_time);
        std::fs::remove_file(&path).unwrap();
    }
}
