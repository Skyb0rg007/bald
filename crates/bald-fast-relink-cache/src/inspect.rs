use crate::manifest::FileCheck;
use crate::stat_sweep::{Candidate, CandidateKind};
use bald_elf_archive_patch::resize::rejects_ordinary_resize;
use bald_fast_relink_plan::{CacheMtimeRepair, FastRelinkMiss};
use bald_input_cache_format::{CacheEntryRecord, Loaded};
use bald_input_cache_patch::PatchFile;
use bald_input_fingerprint::{UNKNOWN_CONTENT_HASH, probe_hash};
use bald_input_name::{MetadataIdentity, NoteTime};
use bald_input_patch_bytes::InputBytes;
use bald_performance_policy::fast_relink::{InspectionRoute, PRODUCTION as FAST_RELINK_POLICY};

pub(crate) struct Inspection<P> {
    pub repairs: Vec<CacheMtimeRepair>,
    pub patch_files: Vec<P>,
}

/// Build a proved patch from a candidate, or decline with `None`.
pub(crate) type Build<'a, P> =
    dyn Fn(&FileCheck<'_>, InputBytes, u64, Option<NoteTime>) -> Option<P> + Sync + 'a;

/// Bounded changed-input reads, mapped rather than copied when `map`.
#[derive(Clone, Copy)]
pub(crate) struct Reads<'proof> {
    pub limit: u64,
    pub map: bool,
    pub requires_patch_entry: bool,
    pub fixed_macho_inputs: Option<&'proof dyn bald_fast_relink_plan::ResizeProof>,
    /// The most changed files the proof takes.
    pub max_files: usize,
}

enum Inspected<P> {
    Repair(CacheMtimeRepair),
    Patch(P),
}

impl<P> Inspection<P> {
    fn empty() -> Self {
        Self {
            repairs: Vec::new(),
            patch_files: Vec::new(),
        }
    }

    fn push(&mut self, item: Inspected<P>) {
        match item {
            Inspected::Repair(repair) => self.repairs.push(repair),
            Inspected::Patch(patch_file) => self.patch_files.push(patch_file),
        }
    }
}

/// Read or map bytes with a stable identity and the timestamp to record.
fn read_candidate(
    check: &FileCheck<'_>,
    observed: Option<MetadataIdentity>,
    reads: Reads<'_>,
) -> Option<(InputBytes, Option<NoteTime>)> {
    let (data, time) = InputBytes::read(&check.disk_path, observed, reads.limit, reads.map)?;
    // Equal thin-archive bytes in another directory can name different
    // member files. The old manifest only proves the old member paths.
    if check.renamed
        && data.starts_with(b"!<thin>\n")
        && std::path::Path::new(check.path).parent()
            != std::path::Path::new(check.cache_path).parent()
    {
        return None;
    }
    Some((data, time))
}

fn resize_fits(candidate: &Candidate<'_, '_>, data: &[u8], reads: Reads<'_>) -> bool {
    candidate.kind != CandidateKind::SizeChanged
        || reads
            .fixed_macho_inputs
            .is_none_or(|proof| proof.permits(candidate.check.cache_path, data))
}

fn inspection_bytes(candidates: &[Candidate<'_, '_>]) -> u64 {
    candidates
        .iter()
        .map(|c| c.observed.map_or(c.check.size, |id| id.size))
        .fold(0, u64::saturating_add)
}

pub(crate) fn inspect<P: Send>(
    loaded: &Loaded<'_>,
    candidates: &[Candidate<'_, '_>],
    file_count: usize,
    positional_rename: bool,
    limit: Reads<'_>,
    build: &Build<'_, P>,
) -> Result<Inspection<P>, FastRelinkMiss> {
    if candidates.is_empty() {
        return Ok(Inspection::empty());
    }
    let bytes = inspection_bytes(candidates);
    if bytes > limit.limit {
        return Err(FastRelinkMiss::InspectionBytePolicy {
            bytes,
            limit: limit.limit,
        });
    }
    // Ordinary Mach-O snapshots include the complete section geometry: a
    // resized loose object cannot patch or repair timestamps. Archives may
    // resize unselected members, so keep their existing inspection path.
    if limit
        .fixed_macho_inputs
        .is_some_and(|proof| proof.fixed_objects())
        && candidates.iter().any(|candidate| {
            if candidate.kind != CandidateKind::SizeChanged {
                return false;
            }
            let mut magic = [0; 4];
            std::fs::File::open(candidate.check.disk_path.as_ref())
                .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut magic))
                .is_ok()
                && magic == [0xcf, 0xfa, 0xed, 0xfe]
        })
    {
        return Err(FastRelinkMiss::PatchProofFailed);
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
    candidate_count: usize,
    observed: Option<MetadataIdentity>,
    limit: Reads<'_>,
    build: &Build<'_, P>,
) -> Result<Inspected<P>, FastRelinkMiss> {
    let check = candidate.check;
    let cannot_repair =
        candidate.kind == CandidateKind::SizeChanged || check.chash == UNKNOWN_CONTENT_HASH;
    // Neither size changes nor unknown digests can prove timestamp repairs.
    // Once the quota is exhausted, their bytes cannot change the verdict.
    if !can_patch && cannot_repair {
        return Err(FastRelinkMiss::InspectionFilePolicy {
            candidates: candidate_count,
            limit: limit.max_files,
        });
    }
    // No entry means no ELF patch; an unknown digest cannot prove a repair.
    if limit.requires_patch_entry
        && cannot_repair
        && !loaded.index.contains_key(check.cache_path.as_bytes())
    {
        return Err(FastRelinkMiss::PatchProofFailed);
    }
    let (data, verified_time) =
        read_candidate(check, observed, limit).ok_or(FastRelinkMiss::InputProofFailed)?;
    if !resize_fits(candidate, &data, limit) {
        return Err(FastRelinkMiss::PatchProofFailed);
    }
    if limit.requires_patch_entry
        && candidate.kind == CandidateKind::SizeChanged
        && rejects_ordinary_resize(loaded, check.cache_path, &data)
    {
        return Err(FastRelinkMiss::PatchProofFailed);
    }
    let new_content_hash = probe_hash(&data);
    if candidate.kind == CandidateKind::SameSize {
        if data.len() as u64 != check.size {
            return Err(FastRelinkMiss::InputProofFailed);
        }
        if new_content_hash == check.chash {
            return Ok(Inspected::Repair(cache_repair(
                loaded,
                check,
                verified_time,
            )));
        }
    }
    if !can_patch {
        return Err(FastRelinkMiss::InspectionFilePolicy {
            candidates: candidate_count,
            limit: limit.max_files,
        });
    }
    let patch_file = build(check, data, new_content_hash, verified_time)
        .ok_or(FastRelinkMiss::PatchProofFailed)?;
    Ok(Inspected::Patch(patch_file))
}

fn inspect_serial<P>(
    loaded: &Loaded<'_>,
    candidates: &[Candidate<'_, '_>],
    limit: Reads<'_>,
    build: &Build<'_, P>,
) -> Result<Inspection<P>, FastRelinkMiss> {
    let mut result = Inspection::empty();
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
            loaded,
            candidate,
            can_patch,
            candidates.len(),
            None,
            limit,
            build,
        )?);
    }
    Ok(result)
}

fn inspect_parallel<P: Send>(
    loaded: &Loaded<'_>,
    candidates: &[Candidate<'_, '_>],
    limit: Reads<'_>,
    build: &Build<'_, P>,
) -> Result<Inspection<P>, FastRelinkMiss> {
    // Indexed collection preserves command-line order in the combined patch
    // plan. One failed read or build rejects the whole proof.
    use rayon::prelude::*;
    let stable_reads = FAST_RELINK_POLICY.stable_reads(candidates.len());
    let inspected: Result<Vec<Inspected<P>>, FastRelinkMiss> = candidates
        .par_iter()
        .map(|candidate| {
            inspect_candidate(
                loaded,
                candidate,
                true,
                candidates.len(),
                stable_reads.then_some(candidate.observed).flatten(),
                limit,
                build,
            )
        })
        .collect();
    let mut result = Inspection::empty();
    for item in inspected? {
        result.push(item);
    }
    Ok(result)
}

fn inspect_bulk_rename<P: Send>(
    loaded: &Loaded<'_>,
    candidates: &[Candidate<'_, '_>],
    limit: Reads<'_>,
    build: &Build<'_, P>,
) -> Result<Inspection<P>, FastRelinkMiss> {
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
            if !resize_fits(candidate, &data, limit) {
                return None;
            }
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
    let probed = probed.ok_or(FastRelinkMiss::InputProofFailed)?;
    let mut result = Inspection::empty();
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
        return Err(FastRelinkMiss::InspectionFilePolicy {
            candidates: changed.len(),
            limit: limit.max_files,
        });
    }
    let built: Option<Vec<P>> = changed
        .into_par_iter()
        .map(|(index, data, hash, mtime)| build(candidates[index].check, data, hash, mtime))
        .collect();
    result.patch_files = built.ok_or(FastRelinkMiss::PatchProofFailed)?;
    Ok(result)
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
    bald_elf_archive_patch::build(
        loaded,
        output,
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
        data,
        new_content_hash,
        verified_time,
    )
}

#[cfg(test)]
mod tests {
    use super::{FileCheck, InputBytes, Reads, read_candidate};
    use bald_input_name::note_time;

    /// Record each read's own timestamps, which may differ from a later commit.
    #[test]
    fn candidate_reads_prove_their_times() {
        let path = std::env::temp_dir().join(format!(
            "bald-candidate-read-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let name = path.to_str().unwrap();
        let check = FileCheck {
            cache_path: name,
            path: name,
            disk_path: std::borrow::Cow::Borrowed(name),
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
        for size in [4, (4 << 20) + 1] {
            let bytes = vec![b'A'; size];
            std::fs::write(&path, &bytes).unwrap();
            // Past the racy window, whose reads record no stamp.
            std::thread::sleep(std::time::Duration::from_millis(60));
            let read_time = note_time(&std::fs::metadata(&path).unwrap());
            for map in [false, true] {
                let reads = Reads {
                    limit: 8 << 20,
                    map,
                    requires_patch_entry: false,
                    fixed_macho_inputs: None,
                    max_files: 1,
                };
                let (data, time) = read_candidate(&check, None, reads).unwrap();
                assert_eq!(&*data, &bytes, "map={map}, size={size}");
                assert_eq!(time, Some(read_time), "map={map}, size={size}");
                assert_eq!(
                    matches!(data, InputBytes::Mapped(..)),
                    map || size > 4 << 20
                );
                assert!(read_candidate(&check, None, Reads { limit: 3, ..reads }).is_none());
            }
        }
        let before = bald_input_cache_io::stat_id(&std::fs::metadata(&path).unwrap());
        let read_time = note_time(&std::fs::metadata(&path).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(&path, b"BBBBB").unwrap();
        assert_ne!(note_time(&std::fs::metadata(&path).unwrap()), read_time);
        for map in [false, true] {
            let reads = Reads {
                limit: 8 << 20,
                map,
                requires_patch_entry: false,
                fixed_macho_inputs: None,
                max_files: 1,
            };
            assert!(read_candidate(&check, Some(before), reads).is_none());
        }
        let candidate = super::Candidate {
            check: &check,
            kind: super::CandidateKind::SizeChanged,
            observed: Some(bald_input_cache_io::stat_id(
                &std::fs::metadata(&path).unwrap(),
            )),
        };
        assert_eq!(super::inspection_bytes(&[candidate]), 5);
        std::fs::remove_file(&path).unwrap();
    }
}
