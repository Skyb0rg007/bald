use bald_elf_archive_patch::resize::rejects_ordinary_resize;
use bald_fast_relink_plan::input::{Candidate, CandidateKind, FileCheck};
use bald_fast_relink_plan::{CacheMtimeRepair, FastRelinkMiss};
use bald_input_cache_format::{CacheEntryRecord, Loaded};
use bald_input_cache_patch::PatchFile;
use bald_input_fingerprint::{ProbeHasher, UNKNOWN_CONTENT_HASH, probe_hash};
use bald_input_name::{MetadataIdentity, NoteTime};
use bald_input_patch_bytes::InputBytes;
use bald_performance_policy::fast_relink::{InspectionRoute, PRODUCTION as FAST_RELINK_POLICY, PatchBackend};

pub struct Inspection<P> {
    pub repairs: Vec<CacheMtimeRepair>,
    pub patch_files: Vec<P>,
}

/// Build a proved patch, preserving backend refusal reasons during inspection.
pub type Build<'a, P> =
    dyn Fn(&FileCheck<'_>, InputBytes, u64, Option<NoteTime>) -> Result<P, FastRelinkMiss> + Sync + 'a;

/// Bounded changed-input reads, mapped rather than copied when `map`.
#[derive(Clone, Copy)]
pub struct Reads<'proof> {
    pub digests: Option<&'proof bald_input_probe_digests::Digests>,
    pub limit: u64,
    pub map: bool,
    /// Medium-input mapping after a changed prefix, disabled by any repair.
    pub map_medium: bool,
    pub requires_patch_entry: bool,
    pub fixed_macho_inputs: Option<&'proof dyn bald_fast_relink_plan::ResizeProof>,
    /// The most changed files the proof takes.
    pub max_files: usize,
    /// The most bytes of loose objects whose sizes changed (they changed,
    /// then, whatever they hold) that a backend places sooner than a full
    /// link does: past it nothing is read or hashed.
    pub rebuilt_limit: Option<u64>,
    /// The most loose objects that changed that it places sooner.
    pub rebuilt_most: usize,
}

enum Inspected<P> {
    Repair(CacheMtimeRepair),
    Patch(P),
}

impl<P> Inspection<P> {
    fn empty() -> Self {
        Self { repairs: Vec::new(), patch_files: Vec::new() }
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
    // Small private reads avoid mmap and late borrowed-source checks on Darwin.
    let small = cfg!(target_os = "macos") && observed.map_or(check.size, |id| id.size) <= 16 << 10;
    let size = observed.map_or(check.size, |id| id.size);
    let medium_batch = cfg!(target_os = "linux") && reads.requires_patch_entry && reads.map_medium && size >= 64 << 10;
    let (data, time) =
        InputBytes::read(&check.disk_path, observed, reads.limit, (reads.map || medium_batch) && !small)?;
    // A thin archive moved to another directory names different member paths.
    if check.renamed
        && data.starts_with(b"!<thin>\n")
        && std::path::Path::new(check.path).parent() != std::path::Path::new(check.cache_path).parent()
    {
        return None;
    }
    Some((data, time))
}

/// When a rebuilt object is what the cache has it as, the time it was read
/// at: found by hashing it piece by piece through storage its thread keeps.
/// A header's edit rebuilds hundreds of objects to what they were, and
/// mapping each had every thread wait for the address space.
fn unchanged(check: &FileCheck<'_>, observed: Option<MetadataIdentity>) -> Option<NoteTime> {
    thread_local!(static PIECE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) });
    let path = std::path::Path::new(check.disk_path.as_ref());
    let before = observed.or_else(|| bald_input_cache_io::stat_path(path).map(|(_, id)| id))?;
    // A wide input is hashed in pieces where it is mapped whole.
    let wide = before.size >= bald_input_fingerprint::WIDE as u64;
    if !cfg!(target_os = "linux") || check.chash == UNKNOWN_CONTENT_HASH || before.size != check.size || wide {
        return None;
    }
    PIECE.with_borrow_mut(|piece| {
        piece.resize(256 << 10, 0);
        // An archive's digest is noted where it is read whole.
        let (mut hash, mut archive, mut first) = (ProbeHasher::default(), false, true);
        let time = bald_input_cache_io::scan_stable_patch_candidate(&check.disk_path, before, piece, |bytes| {
            archive |= std::mem::take(&mut first) && bytes.starts_with(b"!<");
            hash.write(bytes);
        })?;
        (!archive && hash.finish() == check.chash).then_some(time)
    })
}

fn resize_fits(candidate: &Candidate<'_, '_>, data: &[u8], reads: Reads<'_>) -> bool {
    candidate.kind != CandidateKind::SizeChanged
        || reads.fixed_macho_inputs.is_none_or(|proof| proof.permits(candidate.check.cache_path, data))
}

/// Whether the candidate is a loose object: one the cache records, and
/// not as an archive.
fn loose(loaded: &Loaded<'_>, candidate: &Candidate<'_, '_>) -> bool {
    let archive = |entry: &bald_input_cache_format::EntryView<'_>| {
        entry.patch.starts_with(b"BELFA") || entry.patch.starts_with(b"BELFT")
    };
    loaded.index.get(candidate.check.cache_path.as_bytes()).is_some_and(|entry| !archive(entry))
}

/// The members of an archive whose size is not the one the link recorded
/// for them: their bytes, and how many they are. A member it did not
/// record, or one of the same size, counts for nothing: this is the least
/// an edit rebuilt.
///
/// `rustc` names a codegen unit's object after the session that built it,
/// so every member of a library it rebuilds has another name than the link
/// recorded: such a member is told by its name in every build.
fn resized(loaded: &Loaded<'_>, candidate: &Candidate<'_, '_>) -> (u64, usize) {
    let mapped = bald_input_patch_bytes::InputBytes::map(&candidate.check.disk_path, candidate.observed, u64::MAX);
    let Some((bytes, _)) = mapped else {
        return (0, 0);
    };
    let archive = candidate.check.cache_path;
    let members = bald_elf_archive_patch::regular_members(&bytes).unwrap_or_default();
    let unit = bald_rustc_unit_name::unit_name;
    // The recorded members by their unit names, if any member has one of
    // its own; a unit two members share tells neither.
    let units = std::cell::OnceCell::new();
    let recorded = || {
        let mut units: rustc_hash::FxHashMap<String, Option<u64>> = rustc_hash::FxHashMap::default();
        for (key, entry) in loaded.index.iter() {
            let member = std::str::from_utf8(key).ok().and_then(|key| key.strip_prefix(archive));
            if let Some(member) = member.and_then(|member| member.strip_prefix('(')?.strip_suffix(')')) {
                units.entry(unit(member).into_owned()).and_modify(|size| *size = None).or_insert(Some(entry.size));
            }
        }
        units
    };
    let was = |name: &str| match loaded.index.get(format!("{archive}({name})").as_bytes()) {
        Some(entry) => Some(entry.size),
        None => {
            Some(unit(name)).filter(|unit| unit != name).and_then(|unit| *units.get_or_init(recorded).get(&*unit)?)
        }
    };
    let resized = members.iter().filter(|(name, data)| was(name).is_some_and(|size| size != data.len() as u64));
    resized.fold((0, 0), |(bytes, count), (_, data)| (bytes + data.len() as u64, count + 1))
}

fn inspection_bytes(candidates: &[Candidate<'_, '_>]) -> u64 {
    inspection_bytes_of(candidates.iter())
}

fn inspection_bytes_of<'a, 'c: 'a, 'l: 'c>(candidates: impl Iterator<Item = &'a Candidate<'c, 'l>>) -> u64 {
    candidates.map(|c| c.observed.map_or(c.check.size, |id| id.size)).fold(0, u64::saturating_add)
}

pub fn inspect<P: Send>(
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
    // Small cache checks can run before the link creates its worker pool.
    // Parallel iteration here must use an active pool rather than start Rayon's global one.
    let parallel = rayon::current_thread_index().is_some();
    let bytes = inspection_bytes(candidates);
    if bytes > limit.limit {
        return Err(FastRelinkMiss::InspectionBytePolicy { bytes, limit: limit.limit });
    }
    if let Some(most) = limit.rebuilt_limit {
        let rebuilt = |c: &&Candidate<'_, '_>| c.kind == CandidateKind::SizeChanged && loose(loaded, c);
        let mut bytes = inspection_bytes_of(candidates.iter().filter(rebuilt));
        // An archive's members of another size than they were changed too,
        // which its headers say: a build that archives its objects is told
        // so before the archive is read.
        let archived = |c: &&Candidate<'_, '_>| c.kind == CandidateKind::SizeChanged && !loose(loaded, c);
        let mut members = 0;
        for candidate in candidates.iter().filter(archived) {
            if bytes <= most && members <= limit.rebuilt_most {
                let (more, count) = resized(loaded, candidate);
                (bytes, members) = (bytes.saturating_add(more), members + count);
            }
        }
        if bytes > most {
            return Err(FastRelinkMiss::InspectionBytePolicy { bytes, limit: most });
        }
        if members > limit.rebuilt_most {
            return Err(FastRelinkMiss::InspectionFilePolicy { candidates: members, limit: limit.rebuilt_most });
        }
        // A loose object of the size it was changed too, unless it hashes
        // as it did. Where they may be too many, or too much, they are
        // hashed before any archive is: a Rust build rewrites gigabytes of
        // libraries, which were read whole to be told what
        // megabytes of objects say.
        let told = |c: &&Candidate<'_, '_>| {
            let check = c.check;
            let size = c.observed.map_or(check.size, |id| id.size);
            let hashed = !check.renamed && check.chash != UNKNOWN_CONTENT_HASH;
            c.kind == CandidateKind::SameSize
                && hashed
                && size < bald_input_fingerprint::WIDE as u64
                && loose(loaded, c)
        };
        let resized = candidates.iter().filter(rebuilt).count();
        let same: Vec<&Candidate<'_, '_>> = candidates.iter().filter(told).collect();
        let may = bytes.saturating_add(inspection_bytes_of(same.iter().copied())) > most
            || resized + same.len() > limit.rebuilt_most;
        if cfg!(target_os = "linux") && may && !same.is_empty() {
            use rayon::prelude::*;
            let changed = |c: &&&Candidate<'_, '_>| unchanged(c.check, c.observed).is_none();
            let changed: Vec<&Candidate<'_, '_>> = if parallel {
                same.par_iter().filter(changed).copied().collect()
            } else {
                same.iter().filter(changed).copied().collect()
            };
            let bytes = bytes.saturating_add(inspection_bytes_of(changed.iter().copied()));
            if bytes > most {
                return Err(FastRelinkMiss::InspectionBytePolicy { bytes, limit: most });
            }
            if resized + changed.len() > limit.rebuilt_most {
                let candidates = resized + changed.len();
                return Err(FastRelinkMiss::InspectionFilePolicy { candidates, limit: limit.rebuilt_most });
            }
        }
    }
    // A resized input cannot be a timestamp-only repair. If these alone
    // exceed the patch ceiling, skip content reads and rebuild immediately.
    if limit.requires_patch_entry
        && candidates.iter().filter(|c| c.kind == CandidateKind::SizeChanged).count() > limit.max_files
    {
        return Err(FastRelinkMiss::ResizeCountPolicy { limit: limit.max_files });
    }
    let backend = if limit.requires_patch_entry { PatchBackend::Elf } else { PatchBackend::Foreign };
    match FAST_RELINK_POLICY.inspection_route(positional_rename, file_count, candidates.len(), backend) {
        InspectionRoute::Serial => inspect_serial(loaded, candidates, limit, build, parallel),
        InspectionRoute::Parallel => inspect_batch(loaded, candidates, limit, build, parallel),
        InspectionRoute::BulkRename => inspect_bulk_rename(loaded, candidates, limit, build, parallel),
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
    let cannot_repair = candidate.kind == CandidateKind::SizeChanged || check.chash == UNKNOWN_CONTENT_HASH;
    if !can_patch && cannot_repair {
        return Err(FastRelinkMiss::InspectionFilePolicy { candidates: candidate_count, limit: limit.max_files });
    }
    if limit.requires_patch_entry && cannot_repair && !loaded.index.contains_key(check.cache_path.as_bytes()) {
        return Err(FastRelinkMiss::PatchProofFailed);
    }
    let (data, verified_time) = read_candidate(check, observed, limit).ok_or(FastRelinkMiss::InputProofFailed)?;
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
    record_digest(limit, check, &data, new_content_hash);
    if candidate.kind == CandidateKind::SameSize {
        if data.len() as u64 != check.size {
            return Err(FastRelinkMiss::InputProofFailed);
        }
        if new_content_hash == check.chash {
            return Ok(Inspected::Repair(cache_repair(loaded, check, verified_time)));
        }
    }
    if !can_patch {
        return Err(FastRelinkMiss::InspectionFilePolicy { candidates: candidate_count, limit: limit.max_files });
    }
    let patch_file = build(check, data, new_content_hash, verified_time)?;
    Ok(Inspected::Patch(patch_file))
}

/// The repair of a rebuilt object that is what it was, if it is.
fn repaired<P>(loaded: &Loaded<'_>, candidate: &Candidate<'_, '_>, stable: bool) -> Option<Inspected<P>> {
    let observed = (stable || cfg!(target_os = "macos")).then_some(candidate.observed).flatten();
    // Not an archive, which is read where it is mapped: reading it here
    // too told nothing, and was half of what a small Rust patch took.
    let archive = |entry: &bald_input_cache_format::EntryView<'_>| {
        entry.patch.starts_with(b"BELFA") || entry.patch.starts_with(b"BELFT")
    };
    let object = !loaded.index.get(candidate.check.cache_path.as_bytes()).is_some_and(archive);
    let same = candidate.kind == CandidateKind::SameSize && object;
    let time = same.then(|| unchanged(candidate.check, observed))??;
    Some(Inspected::Repair(cache_repair(loaded, candidate.check, Some(time))))
}

fn inspect_serial<P: Send>(
    loaded: &Loaded<'_>,
    candidates: &[Candidate<'_, '_>],
    limit: Reads<'_>,
    build: &Build<'_, P>,
    parallel: bool,
) -> Result<Inspection<P>, FastRelinkMiss> {
    use rayon::prelude::*;
    let mut result = Inspection::empty();
    let mut rebuilt = 0u64;
    // Candidates are taken in order, each after the last. Those that are
    // what they were are found some at a time first: a header's edit
    // rebuilds hundreds of objects so, and hashing them one by one was
    // most of such a relink.
    for some in candidates.chunks(32) {
        let repair = |c: &Candidate<'_, '_>| repaired(loaded, c, false);
        let same: Vec<Option<Inspected<P>>> =
            if parallel { some.par_iter().map(repair).collect() } else { some.iter().map(repair).collect() };
        for (candidate, same) in some.iter().zip(same) {
            // If the sweep found more candidates than the measured patch ceiling,
            // inspect at most eight actual edits before falling back. Timestamp-
            // only rebuilds do not count against that early sample.
            let can_patch =
                FAST_RELINK_POLICY.can_patch_within(limit.max_files, candidates.len(), result.patch_files.len());
            let observed = cfg!(target_os = "macos").then_some(candidate.observed).flatten();
            let inspected = match same {
                Some(same) => same,
                None => inspect_candidate(loaded, candidate, can_patch, candidates.len(), observed, limit, build)?,
            };
            // Objects that keep their size when rebuilt are found changed one
            // by one: past what the backend places sooner than a full link,
            // the rest are not read.
            if matches!(inspected, Inspected::Patch(_)) && loose(loaded, candidate) {
                rebuilt = rebuilt.saturating_add(candidate.observed.map_or(candidate.check.size, |id| id.size));
                if let Some(limit) = limit.rebuilt_limit.filter(|&most| rebuilt > most) {
                    return Err(FastRelinkMiss::InspectionBytePolicy { bytes: rebuilt, limit });
                }
            }
            result.push(inspected);
        }
    }
    Ok(result)
}

fn inspect_batch<P: Send>(
    loaded: &Loaded<'_>,
    candidates: &[Candidate<'_, '_>],
    limit: Reads<'_>,
    build: &Build<'_, P>,
    parallel: bool,
) -> Result<Inspection<P>, FastRelinkMiss> {
    // Indexed collection preserves command-line order in the combined patch
    // plan. One failed read or build rejects the whole proof.
    use rayon::prelude::*;
    let stable_reads = FAST_RELINK_POLICY.stable_reads(candidates.len());
    let eligible = cfg!(target_os = "linux")
        && limit.requires_patch_entry
        && !limit.map
        && stable_reads
        && candidates.iter().any(|c| (64 << 10..=256 << 10).contains(&c.observed.map_or(c.check.size, |id| id.size)));
    let prefix = if eligible { candidates.len().min(8) } else { 0 };
    let inspect = |candidate: &Candidate<'_, '_>, reads| {
        if let Some(same) = repaired(loaded, candidate, stable_reads) {
            return Ok(same);
        }
        inspect_candidate(
            loaded,
            candidate,
            true,
            candidates.len(),
            stable_reads.then_some(candidate.observed).flatten(),
            reads,
            build,
        )
    };
    // Private prefix reads retain the cheap timestamp-only path. Sampling
    // changes only I/O; every candidate still needs the complete proof.
    let sample = |c: &Candidate<'_, '_>| inspect(c, limit);
    let first: Vec<_> = if parallel {
        candidates[..prefix].par_iter().map(sample).collect::<Result<_, _>>()?
    } else {
        candidates[..prefix].iter().map(sample).collect::<Result<_, _>>()?
    };
    let enable = prefix != 0 && first.iter().all(|item| matches!(item, Inspected::Patch(_)));
    let mapping = std::sync::atomic::AtomicBool::new(enable);
    let collect = |c: &Candidate<'_, '_>| {
        let reads = Reads { map_medium: enable && mapping.load(std::sync::atomic::Ordering::Relaxed), ..limit };
        let item = inspect(c, reads)?;
        if reads.map_medium && matches!(&item, Inspected::Repair(_)) {
            // A mixed batch stops mapping after the first timestamp
            // repair, apart from candidates already in flight.
            mapping.store(false, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(item)
    };
    let rest: Vec<_> = if parallel {
        candidates[prefix..].par_iter().map(collect).collect::<Result<_, FastRelinkMiss>>()?
    } else {
        candidates[prefix..].iter().map(collect).collect::<Result<_, FastRelinkMiss>>()?
    };
    let mut result = Inspection::empty();
    for item in first.into_iter().chain(rest) {
        result.push(item);
    }
    Ok(result)
}

fn inspect_bulk_rename<P: Send>(
    loaded: &Loaded<'_>,
    candidates: &[Candidate<'_, '_>],
    limit: Reads<'_>,
    build: &Build<'_, P>,
    parallel: bool,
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
    let probe = |(index, candidate): (usize, &Candidate<'_, '_>)| {
        let check = candidate.check;
        // An object of its size that hashes as it did is told by pieces
        // read through its thread's storage: mapping each of a Rust
        // build's renamed units had every thread wait for the address
        // space, 6 ms of a 35 ms ripgrep patch.
        if candidate.kind == CandidateKind::SameSize
            && let Some(time) = unchanged(check, candidate.observed)
        {
            return Some(RenameProbe::Repair(cache_repair(loaded, check, Some(time))));
        }
        let (data, verified_time) = read_candidate(check, candidate.observed, limit)?;
        if !resize_fits(candidate, &data, limit) {
            return None;
        }
        let content_hash = probe_hash(&data);
        record_digest(limit, check, &data, content_hash);
        if candidate.kind == CandidateKind::SameSize && data.len() as u64 == check.size && content_hash == check.chash {
            Some(RenameProbe::Repair(cache_repair(loaded, check, verified_time)))
        } else {
            Some(RenameProbe::Changed(index, data, content_hash, verified_time))
        }
    };
    let probed: Option<Vec<RenameProbe>> = if parallel {
        candidates.par_iter().enumerate().map(probe).collect()
    } else {
        candidates.iter().enumerate().map(probe).collect()
    };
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
        return Err(FastRelinkMiss::InspectionFilePolicy { candidates: changed.len(), limit: limit.max_files });
    }
    let patch = |(index, data, hash, mtime): (usize, InputBytes, u64, Option<NoteTime>)| {
        build(candidates[index].check, data, hash, mtime)
    };
    let built: Result<Vec<P>, FastRelinkMiss> =
        if parallel { changed.into_par_iter().map(patch).collect() } else { changed.into_iter().map(patch).collect() };
    result.patch_files = built?;
    Ok(result)
}

fn record_digest(reads: Reads<'_>, check: &FileCheck<'_>, data: &InputBytes, hash: u64) {
    if let Some(digests) = reads.digests
        && (data.starts_with(b"!<arch>\n") || data.starts_with(b"!<thin>\n"))
    {
        digests.record(std::path::Path::new(check.disk_path.as_ref()), data.generation(), hash);
    }
}

fn cache_repair(loaded: &Loaded<'_>, candidate: &FileCheck<'_>, verified_time: Option<NoteTime>) -> CacheMtimeRepair {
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

pub fn build_patch_file(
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
    use super::{Candidate, CandidateKind, FileCheck, inspection_bytes};
    use bald_input_name::MetadataIdentity;
    #[test]
    fn inspection_budget_counts_current_sizes() {
        let check = FileCheck {
            cache_path: "input.o",
            path: "input.o",
            disk_path: "input.o".into(),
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
        let candidate = Candidate {
            check: &check,
            kind: CandidateKind::SizeChanged,
            observed: Some(MetadataIdentity { size: 5, mtime_ns: 0, inode: 0, device: 0 }),
        };
        assert_eq!(inspection_bytes(&[candidate]), 5);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn medium_batch_mapping_keeps_the_opened_generation_and_read_budget() {
        use super::{Reads, read_candidate};
        use bald_input_patch_bytes::InputBytes;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input.o");
        let bytes = vec![0x5a; 80 << 10];
        std::fs::write(&path, &bytes).unwrap();
        let observed = bald_input_cache_io::stat_id(&std::fs::metadata(&path).unwrap());
        let check = FileCheck {
            cache_path: "input.o",
            path: "input.o",
            disk_path: path.to_str().unwrap().into(),
            renamed: false,
            size: bytes.len() as u64,
            mtime_ns: observed.mtime_ns,
            stamp: 0,
            chash: 0,
            size_field_off: 0,
            mtime_field_off: 0,
            chash_field_off: 0,
            path_field_off: 0,
        };
        let reads = Reads {
            digests: None,
            limit: 1 << 20,
            map: false,
            map_medium: false,
            requires_patch_entry: true,
            fixed_macho_inputs: None,
            max_files: 1024,
            rebuilt_limit: None,
            rebuilt_most: usize::MAX,
        };
        let (local, _) = read_candidate(&check, Some(observed), reads).unwrap();
        let mapped_reads = Reads { map_medium: true, ..reads };
        let (batch, _) = read_candidate(&check, Some(observed), mapped_reads).unwrap();
        assert!(matches!(&local, InputBytes::Read(_)));
        assert!(matches!(&batch, InputBytes::Mapped(..)));
        assert_eq!(&*batch, &bytes);
        assert!(read_candidate(&check, Some(observed), Reads { limit: 32, ..mapped_reads }).is_none());
        let replacement = dir.path().join("replacement.o");
        std::fs::write(&replacement, vec![0xa5; bytes.len()]).unwrap();
        std::fs::rename(replacement, &path).unwrap();
        // An atomic replacement cannot redirect either retained generation,
        // and a new read cannot claim the previous observation's identity.
        assert_eq!(&*local, &bytes);
        assert_eq!(&*batch, &bytes);
        assert!(read_candidate(&check, Some(observed), mapped_reads).is_none());
    }
}
