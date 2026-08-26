//! Cache-backed null-link and incremental patch transactions.
//!
//! This crate only proves that an existing output can be reused or patched and
//! returns an owned transaction plan. `bald-fast-relink-commit` owns every
//! mutation, while general parse-result caching remains in `bald-input-cache`.

pub use bald_fast_relink_plan::FastVerdict;
use bald_fast_relink_plan::{CacheMtimeRepair, CacheRenamePlan, CacheUpdatePlan, FastPatchPlan};
use bald_input_cache_fingerprint::probe_hash;
use bald_input_cache_patch::{PatchFile, PatchPlan};
use bald_input_cache_state::*;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

const NOTE_HDR: usize = 32;

/// The fast-relink check. `Null` only when the previous link's stored state
/// proves the current invocation would reproduce the output already on disk;
/// `Patch` when changed inputs kept their link-visible shape and only drifted
/// in relocation-free bytes. The caller must explicitly commit either plan.
/// Every doubt returns `Full` without mutating the cache or output.
pub fn fast_relink(current_direct_inputs: &dyn Fn() -> Vec<&'static str>) -> FastVerdict {
    use FastVerdict::Full as F;
    macro_rules! dbg {
        ($($t:tt)*) => {
            if std::env::var_os("BALD_PATCH_DEBUG").is_some() {
                eprintln!("bald-fast-debug: {}", format!($($t)*));
            }
        };
    }
    dbg!("fast_relink: enter");
    if std::env::var_os("BALD_NULL").is_some_and(|v| v == "0") {
        return F;
    }
    let (Some(Some(loaded)), Some(out)) = (LOADED.get(), OUTPUT_PATH.get()) else {
        dbg!("no loaded cache or output path");
        return F;
    };
    let args = ARGS_HASH.load(Ordering::Relaxed);
    let rename_args = RENAME_ARGS_HASH.load(Ordering::Relaxed);
    let strict_args = args != 0 && loaded.args_hash == args;
    let rename_args_match =
        !strict_args && args != 0 && rename_args != 0 && loaded.rename_args_hash == rename_args;
    if (!strict_args && !rename_args_match) || loaded.notes.is_empty() {
        dbg!(
            "args mismatch (stored {:x}/{:x} vs {:x}/{:x}) or empty notes",
            loaded.args_hash,
            loaded.rename_args_hash,
            args,
            rename_args
        );
        return F;
    }
    // Output untouched since we wrote it (and a real file we could have
    // written): stat identity includes inode + device so a recreated file
    // with a copied timestamp doesn't pass.
    let Some((md, output_identity)) = stat_path(out) else {
        return F;
    };
    if !md.is_file()
        || output_identity
            != (
                loaded.out_size,
                loaded.out_mtime_ns,
                loaded.out_ino,
                loaded.out_dev,
            )
    {
        dbg!(
            "output stat mismatch: {:?} vs stored ({}, {}, {}, {})",
            output_identity,
            loaded.out_size,
            loaded.out_mtime_ns,
            loaded.out_ino,
            loaded.out_dev
        );
        return F;
    }
    // Every input file the previous link opened, byte-for-byte criteria
    // (size + mtime_ns); every library probe that missed must still miss.
    let mut p = 0usize;
    let notes = loaded.notes;
    let rd4 = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    if notes.len() < 16 {
        dbg!("notes too short");
        return F;
    }
    let nnotes = rd4(notes, 0) as usize;
    let nmisses = rd4(notes, 4) as usize;
    let ndirect = rd4(notes, 8) as usize;
    p += 16;
    // Decode both lists first (pure memory), then run the stats in
    // parallel: the sweep is one statx per input and dominates the null
    // link on many-object links (2000 files is several milliseconds
    // serially). Small lists stay serial — not worth waking the pool.
    // `mtime_field_off` is each record's absolute mtime position in the
    // cache file, for the in-place repair after a content re-verification.
    let notes_base = loaded.notes_off;
    let mut file_checks: Vec<Check> = Vec::with_capacity(nnotes);
    for _ in 0..nnotes {
        if p + NOTE_HDR > notes.len() {
            dbg!("note header out of bounds at {p}");
            return F;
        }
        let plen = rd4(notes, p) as usize;
        let size = rd_u64(notes, p + 8);
        let mtime_ns = rd_u64(notes, p + 16);
        let chash = rd_u64(notes, p + 24);
        let mtime_field_off = notes_base + p + 16;
        p += NOTE_HDR;
        if p + plen > notes.len() {
            dbg!("note path out of bounds at {p} len {plen}");
            return F;
        }
        let Ok(path) = std::str::from_utf8(&notes[p..p + plen]) else {
            dbg!("note path not utf8 at {p}");
            return F;
        };
        let path_field_off = notes_base + p;
        p = (p + plen).next_multiple_of(8);
        file_checks.push(Check {
            cache_path: path,
            path,
            renamed: false,
            size,
            mtime_ns,
            chash,
            mtime_field_off,
            path_field_off,
        });
    }
    let mut miss_checks: Vec<&str> = Vec::with_capacity(nmisses);
    for _ in 0..nmisses {
        if p + 8 > notes.len() {
            dbg!("miss header out of bounds");
            return F;
        }
        let plen = rd4(notes, p) as usize;
        p += 8;
        if p + plen > notes.len() {
            dbg!("miss path out of bounds");
            return F;
        }
        let Ok(path) = std::str::from_utf8(&notes[p..p + plen]) else {
            dbg!("miss path not utf8");
            return F;
        };
        p = (p + plen).next_multiple_of(8);
        miss_checks.push(path);
    }
    // A relaxed command match is only an invitation to PROVE a positional
    // rename. Same-length paths let the already-validated cache be retargeted
    // in place after the proof; any count, length, or mapping ambiguity takes
    // the ordinary full-link fallback.
    let mut rename_plan = None;
    if rename_args_match {
        // The ordinary strict null path never needs this manifest. Leaving it
        // encoded at the tail costs no per-invocation decode work; only a
        // command whose strict identity moved pays to materialize it.
        let mut old_direct: Vec<(&str, usize)> = Vec::with_capacity(ndirect);
        for _ in 0..ndirect {
            if p + 8 > notes.len() {
                dbg!("direct-input header out of bounds");
                return F;
            }
            let plen = rd4(notes, p) as usize;
            p += 8;
            if p + plen > notes.len() {
                dbg!("direct-input path out of bounds");
                return F;
            }
            let Ok(path) = std::str::from_utf8(&notes[p..p + plen]) else {
                dbg!("direct-input path not utf8");
                return F;
            };
            old_direct.push((path, notes_base + p));
            p = (p + plen).next_multiple_of(8);
        }
        if p != notes.len() {
            dbg!("notes have trailing bytes");
            return F;
        }
        let current = current_direct_inputs();
        if old_direct.len() != current.len() {
            dbg!("direct-input count changed");
            return F;
        }
        let mut forward: rustc_hash::FxHashMap<&str, &str> = Default::default();
        let mut reverse: rustc_hash::FxHashMap<&str, &str> = Default::default();
        let mut writes: Vec<(usize, String)> = Vec::new();
        for ((old, field_off), &new) in old_direct.iter().zip(&current) {
            if old.len() != new.len()
                || forward.get(old).is_some_and(|&seen| seen != new)
                || reverse.get(new).is_some_and(|&seen| seen != *old)
            {
                dbg!("ambiguous or differently-sized positional rename");
                return F;
            }
            forward.insert(old, new);
            reverse.insert(new, old);
            if *old != new {
                writes.push((*field_off, new.to_owned()));
            }
        }
        if writes.is_empty() {
            dbg!("relaxed hash matched without a positional rename");
            return F;
        }
        for check in &mut file_checks {
            let Some(&new) = forward.get(check.cache_path) else {
                continue;
            };
            if new == check.cache_path {
                continue;
            }
            check.path = new;
            check.renamed = true;
            writes.push((check.path_field_off, new.to_owned()));
            if let Some(entry) = loaded.index.get(check.cache_path.as_bytes()) {
                if entry.path_len != new.len() {
                    dbg!("cache-entry path length changed");
                    return F;
                }
                writes.push((entry.path_off, new.to_owned()));
            }
        }
        rename_plan = Some(CacheRenamePlan {
            writes,
            args_hash: args,
            rename_args_hash: rename_args,
        });
    }
    // Verdict per file: unchanged, or "stat moved but same size" — a
    // candidate for content re-verification (a rebuilt object is very
    // often byte-identical: touched headers, restored files, ccache).
    // Anything else fails the null link outright.
    let file_verdict = |c: &Check| -> (u8, Option<StatIdentity>) {
        match std::fs::metadata(c.path) {
            Ok(md) => {
                let id = stat_id(&md);
                let verdict = if id.0 != c.size {
                    3 // changed size: only a shape-check patch can save it
                } else if !c.renamed && id.1 == c.mtime_ns {
                    0 // untouched
                } else {
                    1 // mtime churn: content check decides
                };
                #[cfg(windows)]
                let (id, verdict) = if matches!(verdict, 1 | 3) {
                    let Some(opened) = std::fs::File::open(c.path)
                        .ok()
                        .and_then(|file| stat_file(&file))
                    else {
                        return (2, None);
                    };
                    (opened, if opened.0 != c.size { 3 } else { 1 })
                } else {
                    (id, verdict)
                };
                (verdict, Some(id))
            }
            Err(_) => (2, None),
        }
    };
    let miss_ok = |path: &&str| !std::path::Path::new(path).exists();
    let candidate_stats = Mutex::new(Vec::<(usize, StatIdentity)>::new());
    let (verdicts, misses_ok): (Vec<u8>, bool) = if file_checks.len() >= 64 {
        use rayon::prelude::*;
        (
            file_checks
                .par_iter()
                .enumerate()
                .map(|(i, c)| {
                    let (verdict, stat) = file_verdict(c);
                    if matches!(verdict, 1 | 3)
                        && let Some(stat) = stat
                        && let Ok(mut stats) = candidate_stats.lock()
                    {
                        stats.push((i, stat));
                    }
                    verdict
                })
                .collect(),
            miss_checks.par_iter().all(miss_ok),
        )
    } else {
        (
            file_checks.iter().map(|c| file_verdict(c).0).collect(),
            miss_checks.iter().all(miss_ok),
        )
    };
    let mut candidate_stats = candidate_stats.into_inner().unwrap_or_default();
    candidate_stats.sort_unstable_by_key(|&(i, _)| i);
    if !misses_ok || verdicts.contains(&2) {
        dbg!("miss reappeared or stat error");
        return F;
    }
    // Content-verify the mtime-churned files. Bounded: re-hashing is a
    // full read of each candidate, so past the cap a full link is cheaper
    // than the proof. A hash MATCH is timestamp churn (repair the stored
    // mtime); a MISMATCH becomes a patch candidate if the object kept its
    // link-visible shape, else the whole thing is a full link.
    const MAX_REHASH_BYTES: u64 = 64 << 20;
    // Keep bounded multi-object rebuilds on the patch path too. Eight was the
    // original stage-2 limit, before multi-file plans were exercised. A
    // 512-object crossover sweep kept patching ahead through 128 edits and
    // put it behind by 256, so 128 is the measured conservative ceiling.
    // If the stat sweep already found more candidates than that, preserve
    // the old early exit after eight proven edits: this avoids inspecting
    // 128 files only to fall through to the full link. Mostly-identical
    // timestamp churn can still null-link because repairs do not count here.
    const MAX_PATCH_FILES: usize = 128;
    const PATCH_SAMPLE_FILES: usize = 8;
    const PARALLEL_PATCH_FILES: usize = 32;
    let mut candidates: Vec<(&Check, u8, Option<StatIdentity>)> = Vec::new();
    let mut candidate_stat_i = 0usize;
    for (i, (c, &verdict)) in file_checks.iter().zip(&verdicts).enumerate() {
        if !matches!(verdict, 1 | 3) {
            continue;
        }
        let observed = candidate_stats
            .get(candidate_stat_i)
            .filter(|&&(stat_i, _)| stat_i == i)
            .map(|&(_, stat)| stat);
        candidate_stat_i += usize::from(observed.is_some());
        candidates.push((c, verdict, observed));
    }
    let mut repairs: Vec<&Check> = Vec::new();
    let mut verified_repairs: Vec<(&Check, u64)> = Vec::new();
    let mut patch_files: Vec<PatchFile> = Vec::new();
    if !candidates.is_empty() {
        if candidates.iter().map(|(c, _, _)| c.size).sum::<u64>() > MAX_REHASH_BYTES {
            dbg!("rehash cap exceeded");
            return F;
        }
        let allow_patch = !std::env::var_os("BALD_PATCH").is_some_and(|v| v == "0");
        enum Inspected {
            Repair(usize),
            VerifiedRepair(usize, u64),
            Patch(PatchFile),
        }
        let inspect_candidate =
            |i: usize, c: &Check, v: u8, can_patch: bool, observed: Option<StatIdentity>| {
                let (data, verified_mtime_ns) = if let Some(observed) = observed {
                    let Some((data, mtime_ns)) =
                        read_stable_patch_candidate(c.path, observed, MAX_REHASH_BYTES)
                    else {
                        dbg!("candidate raced or cannot be read {}", c.path);
                        return None;
                    };
                    (data, Some(mtime_ns))
                } else {
                    let data = match std::fs::read(c.path) {
                        Ok(data) => data,
                        Err(_) => {
                            dbg!("cannot read {}", c.path);
                            return None;
                        }
                    };
                    (data, None)
                };
                let new_chash = probe_hash(&data);
                if v == 1 {
                    // Same size. Identical bytes is timestamp churn; the
                    // stat identity in the notes stays valid.
                    if data.len() as u64 != c.size {
                        dbg!("size raced for {}", c.path);
                        return None;
                    }
                    if new_chash == c.chash {
                        return Some(match verified_mtime_ns {
                            Some(mtime_ns) => Inspected::VerifiedRepair(i, mtime_ns),
                            None => Inspected::Repair(i),
                        });
                    }
                }
                if !can_patch {
                    dbg!("patch disabled or too many files");
                    return None;
                }
                let Some(pf) = build_patch_file(loaded, c, data, new_chash, verified_mtime_ns)
                else {
                    dbg!("shape check rejected {}", c.path);
                    return None;
                };
                Some(Inspected::Patch(pf))
            };
        if rename_plan.is_some() && candidates.len() > MAX_PATCH_FILES {
            // Rust-style path churn is the inverse of a bulk edit: hundreds
            // of identities move, but nearly every byte stream is unchanged.
            // First content-classify all candidates in parallel WITHOUT
            // building fingerprints. Only the genuinely changed minority
            // enters the existing (bounded) patch proof below.
            use rayon::prelude::*;
            enum RenameProbe {
                Repair(usize, Option<u64>),
                Changed(usize, Vec<u8>, u64, Option<u64>),
            }
            let probed: Option<Vec<RenameProbe>> = candidates
                .par_iter()
                .enumerate()
                .map(|(i, &(c, v, observed))| {
                    let (data, verified_mtime_ns) = if let Some(observed) = observed {
                        let (data, mtime_ns) =
                            read_stable_patch_candidate(c.path, observed, MAX_REHASH_BYTES)?;
                        (data, Some(mtime_ns))
                    } else {
                        (std::fs::read(c.path).ok()?, None)
                    };
                    let new_chash = probe_hash(&data);
                    if v == 1 && data.len() as u64 == c.size && new_chash == c.chash {
                        Some(RenameProbe::Repair(i, verified_mtime_ns))
                    } else {
                        Some(RenameProbe::Changed(i, data, new_chash, verified_mtime_ns))
                    }
                })
                .collect();
            let Some(probed) = probed else {
                dbg!("parallel rename content proof raced or failed");
                return F;
            };
            let mut changed = Vec::new();
            for item in probed {
                match item {
                    RenameProbe::Repair(i, Some(mtime_ns)) => {
                        verified_repairs.push((candidates[i].0, mtime_ns));
                    }
                    RenameProbe::Repair(i, None) => repairs.push(candidates[i].0),
                    RenameProbe::Changed(i, data, hash, mtime) => {
                        changed.push((i, data, hash, mtime));
                    }
                }
            }
            if changed.len() > MAX_PATCH_FILES || (!allow_patch && !changed.is_empty()) {
                dbg!("too many content changes inside positional rename");
                return F;
            }
            let built: Option<Vec<PatchFile>> = changed
                .into_par_iter()
                .map(|(i, data, hash, mtime)| {
                    build_patch_file(loaded, candidates[i].0, data, hash, mtime)
                })
                .collect();
            let Some(built) = built else {
                dbg!("renamed input shape check rejected");
                return F;
            };
            patch_files = built;
        } else if file_checks.len() >= 64
            && allow_patch
            && (PARALLEL_PATCH_FILES..=MAX_PATCH_FILES).contains(&candidates.len())
        {
            // The stat sweep has already entered Rayon for links this large.
            // Build each independent proof in that same pool; indexed collect
            // preserves command-line order in the combined patch plan. Option's
            // parallel collector short-circuits when any file rejects.
            use rayon::prelude::*;
            let stable_reads = candidates.len() >= 64;
            let inspected: Option<Vec<Inspected>> = candidates
                .par_iter()
                .enumerate()
                .map(|(i, &(c, v, observed))| {
                    inspect_candidate(i, c, v, true, stable_reads.then_some(observed).flatten())
                })
                .collect();
            let Some(inspected) = inspected else {
                dbg!("parallel shape check rejected");
                return F;
            };
            for item in inspected {
                match item {
                    Inspected::Repair(i) => repairs.push(candidates[i].0),
                    Inspected::VerifiedRepair(i, mtime_ns) => {
                        verified_repairs.push((candidates[i].0, mtime_ns));
                    }
                    Inspected::Patch(pf) => patch_files.push(pf),
                }
            }
        } else {
            for (i, &(c, v, _)) in candidates.iter().enumerate() {
                let can_patch = allow_patch
                    && patch_files.len() < MAX_PATCH_FILES
                    && (candidates.len() <= MAX_PATCH_FILES
                        || patch_files.len() < PATCH_SAMPLE_FILES);
                let Some(item) = inspect_candidate(i, c, v, can_patch, None) else {
                    return F;
                };
                match item {
                    Inspected::Repair(i) => repairs.push(candidates[i].0),
                    Inspected::VerifiedRepair(i, mtime_ns) => {
                        verified_repairs.push((candidates[i].0, mtime_ns));
                    }
                    Inspected::Patch(pf) => patch_files.push(pf),
                }
            }
        }
    }
    let mut cache_updates = CacheUpdatePlan {
        repairs: Vec::with_capacity(repairs.len() + verified_repairs.len()),
        rename: rename_plan,
    };
    let repair = |candidate: &Check, verified_mtime_ns| CacheMtimeRepair {
        path: candidate.path.to_owned(),
        note_mtime_off: candidate.mtime_field_off,
        entry_mtime_off: candidate
            .renamed
            .then(|| loaded.index.get(candidate.cache_path.as_bytes()))
            .flatten()
            .map(|entry| entry.entry_off + 24),
        verified_mtime_ns,
    };
    cache_updates
        .repairs
        .extend(repairs.into_iter().map(|candidate| repair(candidate, None)));
    cache_updates.repairs.extend(
        verified_repairs
            .into_iter()
            .map(|(candidate, mtime_ns)| repair(candidate, Some(mtime_ns))),
    );
    if !patch_files.is_empty() {
        return FastVerdict::Patch(FastPatchPlan {
            output: PatchPlan {
                files: patch_files,
                build_id: (loaded.bid_kind == 1).then_some((loaded.bid_off, loaded.bid_len)),
            },
            cache: cache_updates,
        });
    }
    FastVerdict::Null(cache_updates)
}

/// Whether the previous invocation completed a null or patch relink.
///
/// The hint is deliberately advisory and backward compatible: old caches have
/// zero in this padding byte. It lets the automatic router optimize repeated
/// warm relinks while the first warm check after every full link retains the
/// established full-link pool construction order.
pub fn recent_fast_relink() -> bool {
    LOADED
        .get()
        .and_then(|loaded| loaded.as_ref())
        .is_some_and(|loaded| loaded.recent_relink)
}

/// Content probe over a table's raw bytes: three interleaved FNV-1a lanes
/// over 8-byte words (same shape as the build-id digest's inner loop),
/// length folded in, lanes combined. ~memory-bandwidth fast.
/// Serve a cached table if every validator matches.
struct Check<'a> {
    cache_path: &'a str,
    path: &'a str,
    renamed: bool,
    size: u64,
    mtime_ns: u64,
    chash: u64,
    mtime_field_off: usize,
    path_field_off: usize,
}

fn build_patch_file(
    loaded: &Loaded,
    candidate: &Check<'_>,
    data: Vec<u8>,
    new_chash: u64,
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
        new_chash,
        verified_mtime_ns,
    )
}
