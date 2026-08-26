use crate::manifest::FileCheck;
use crate::stat_sweep::{Candidate, CandidateKind};
use bald_fast_relink_plan::CacheMtimeRepair;
use bald_input_cache_fingerprint::probe_hash;
use bald_input_cache_patch::PatchFile;
use bald_input_cache_state::{Loaded, StatIdentity, read_stable_patch_candidate};

const MAX_REHASH_BYTES: u64 = 64 << 20;
// A 512-object crossover sweep kept patching ahead through 128 edits and put
// it behind by 256, so 128 is the measured conservative ceiling.
const MAX_PATCH_FILES: usize = 128;
const PATCH_SAMPLE_FILES: usize = 8;
const PARALLEL_PATCH_FILES: usize = 32;

#[derive(Default)]
pub(crate) struct Inspection {
    pub repairs: Vec<CacheMtimeRepair>,
    pub patch_files: Vec<PatchFile>,
}

enum Inspected {
    Repair(CacheMtimeRepair),
    Patch(PatchFile),
}

pub(crate) fn inspect(
    loaded: &Loaded,
    candidates: &[Candidate<'_>],
    file_count: usize,
    positional_rename: bool,
) -> Option<Inspection> {
    if candidates.is_empty() {
        return Some(Inspection::default());
    }
    if candidates
        .iter()
        .map(|candidate| candidate.check.size)
        .sum::<u64>()
        > MAX_REHASH_BYTES
    {
        fast_debug!("rehash cap exceeded");
        return None;
    }
    let allow_patch = !std::env::var_os("BALD_PATCH").is_some_and(|value| value == "0");

    if positional_rename && candidates.len() > MAX_PATCH_FILES {
        inspect_bulk_rename(loaded, candidates, allow_patch)
    } else if file_count >= 64
        && allow_patch
        && (PARALLEL_PATCH_FILES..=MAX_PATCH_FILES).contains(&candidates.len())
    {
        inspect_parallel(loaded, candidates)
    } else {
        inspect_serial(loaded, candidates, allow_patch)
    }
}

fn inspect_candidate(
    loaded: &Loaded,
    candidate: &Candidate<'_>,
    can_patch: bool,
    observed: Option<StatIdentity>,
) -> Option<Inspected> {
    let check = candidate.check;
    let (data, verified_mtime_ns) = if let Some(observed) = observed {
        let Some((data, mtime_ns)) =
            read_stable_patch_candidate(check.path, observed, MAX_REHASH_BYTES)
        else {
            fast_debug!("candidate raced or cannot be read {}", check.path);
            return None;
        };
        (data, Some(mtime_ns))
    } else {
        let data = match std::fs::read(check.path) {
            Ok(data) => data,
            Err(_) => {
                fast_debug!("cannot read {}", check.path);
                return None;
            }
        };
        (data, None)
    };
    let new_content_hash = probe_hash(&data);
    if candidate.kind == CandidateKind::SameSize {
        if data.len() as u64 != check.size {
            fast_debug!("size raced for {}", check.path);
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
        fast_debug!("patch disabled or too many files");
        return None;
    }
    let Some(patch_file) =
        build_patch_file(loaded, check, data, new_content_hash, verified_mtime_ns)
    else {
        fast_debug!("shape check rejected {}", check.path);
        return None;
    };
    Some(Inspected::Patch(patch_file))
}

fn inspect_serial(
    loaded: &Loaded,
    candidates: &[Candidate<'_>],
    allow_patch: bool,
) -> Option<Inspection> {
    let mut result = Inspection::default();
    for candidate in candidates {
        // If the sweep found more candidates than the measured patch ceiling,
        // inspect at most eight actual edits before falling back. Timestamp-
        // only rebuilds do not count against that early sample.
        let can_patch = allow_patch
            && result.patch_files.len() < MAX_PATCH_FILES
            && (candidates.len() <= MAX_PATCH_FILES
                || result.patch_files.len() < PATCH_SAMPLE_FILES);
        match inspect_candidate(loaded, candidate, can_patch, None)? {
            Inspected::Repair(repair) => result.repairs.push(repair),
            Inspected::Patch(patch_file) => result.patch_files.push(patch_file),
        }
    }
    Some(result)
}

fn inspect_parallel(loaded: &Loaded, candidates: &[Candidate<'_>]) -> Option<Inspection> {
    // Indexed collection preserves command-line order in the combined patch
    // plan. Option's parallel collector rejects the whole proof on one failure.
    use rayon::prelude::*;
    let stable_reads = candidates.len() >= 64;
    let inspected: Option<Vec<Inspected>> = candidates
        .par_iter()
        .map(|candidate| {
            inspect_candidate(
                loaded,
                candidate,
                true,
                stable_reads.then_some(candidate.observed).flatten(),
            )
        })
        .collect();
    let Some(inspected) = inspected else {
        fast_debug!("parallel shape check rejected");
        return None;
    };
    Some(collect(inspected))
}

fn inspect_bulk_rename(
    loaded: &Loaded,
    candidates: &[Candidate<'_>],
    allow_patch: bool,
) -> Option<Inspection> {
    // Rust-style path churn is the inverse of a bulk edit: hundreds of
    // identities move, but nearly every byte stream is unchanged. Classify
    // content first without building fingerprints; only changed files enter
    // the bounded patch proof.
    use rayon::prelude::*;
    enum RenameProbe {
        Repair(CacheMtimeRepair),
        Changed(usize, Vec<u8>, u64, Option<u64>),
    }
    let probed: Option<Vec<RenameProbe>> = candidates
        .par_iter()
        .enumerate()
        .map(|(index, candidate)| {
            let check = candidate.check;
            let (data, verified_mtime_ns) = if let Some(observed) = candidate.observed {
                let (data, mtime_ns) =
                    read_stable_patch_candidate(check.path, observed, MAX_REHASH_BYTES)?;
                (data, Some(mtime_ns))
            } else {
                (std::fs::read(check.path).ok()?, None)
            };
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
    let Some(probed) = probed else {
        fast_debug!("parallel rename content proof raced or failed");
        return None;
    };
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
    if changed.len() > MAX_PATCH_FILES || (!allow_patch && !changed.is_empty()) {
        fast_debug!("too many content changes inside positional rename");
        return None;
    }
    let built: Option<Vec<PatchFile>> = changed
        .into_par_iter()
        .map(|(index, data, hash, mtime)| {
            build_patch_file(loaded, candidates[index].check, data, hash, mtime)
        })
        .collect();
    let Some(built) = built else {
        fast_debug!("renamed input shape check rejected");
        return None;
    };
    result.patch_files = built;
    Some(result)
}

fn collect(inspected: Vec<Inspected>) -> Inspection {
    let mut result = Inspection::default();
    for item in inspected {
        match item {
            Inspected::Repair(repair) => result.repairs.push(repair),
            Inspected::Patch(patch_file) => result.patch_files.push(patch_file),
        }
    }
    result
}

fn cache_repair(
    loaded: &Loaded,
    candidate: &FileCheck,
    verified_mtime_ns: Option<u64>,
) -> CacheMtimeRepair {
    CacheMtimeRepair {
        path: candidate.path.to_owned(),
        note_mtime_off: candidate.mtime_field_off,
        entry_mtime_off: candidate
            .renamed
            .then(|| loaded.index.get(candidate.cache_path.as_bytes()))
            .flatten()
            .map(|entry| entry.entry_off + 24),
        verified_mtime_ns,
    }
}

fn build_patch_file(
    loaded: &Loaded,
    candidate: &FileCheck,
    data: Vec<u8>,
    new_content_hash: u64,
    verified_mtime_ns: Option<u64>,
) -> Option<PatchFile> {
    let cached = loaded
        .index
        .get(candidate.cache_path.as_bytes())
        .map(|entry| bald_input_cache_patch::CachedPatch {
            patch: entry.patch,
            patch_file_off: entry.patch.as_ptr() as usize - loaded.base,
            entry_off: entry.entry_off,
            incremental: loaded.incremental,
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
            mtime_field_off: candidate.mtime_field_off,
            path_field_off: candidate.path_field_off,
        },
        data,
        new_content_hash,
        verified_mtime_ns,
    )
}
