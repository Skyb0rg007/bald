use bald_fast_relink_plan::input::{Candidate, CandidateKind, FileCheck, InputManifest};
use bald_input_cache_io::stat_id;
use bald_input_name::{MetadataIdentity, note_time};

#[derive(Clone, Copy, Eq, PartialEq)]
enum FileVerdict {
    Unchanged,
    Candidate(CandidateKind),
}

pub(crate) fn sweep<'a, 'link>(
    manifest: &'a InputManifest<'link>,
    fixed: bool,
    ordinary_elf: Option<&bald_input_cache_format::Loaded<'_>>,
) -> Option<Vec<Candidate<'a, 'link>>> {
    // One statx per input dominates large null links, so large manifests use
    // the existing Rayon pool. Small lists stay serial to avoid wakeup cost.
    let parallel = bald_performance_policy::fast_relink::PRODUCTION
        .parallel_stat_sweep(manifest.files.len())
        && rayon::current_thread_index().is_some()
        && rayon::current_num_threads() > 1;
    let (verdicts, misses_ok): (Option<Vec<_>>, bool) = if parallel {
        use rayon::prelude::*;
        (
            manifest
                .files
                .par_iter()
                .map(|file| file_verdict(file, fixed, ordinary_elf))
                .collect(),
            manifest
                .misses
                .par_iter()
                .all(|path| bald_input_file_name::absent(path)),
        )
    } else {
        (
            manifest
                .files
                .iter()
                .map(|file| file_verdict(file, fixed, ordinary_elf))
                .collect(),
            manifest
                .misses
                .iter()
                .all(|path| bald_input_file_name::absent(path)),
        )
    };
    let verdicts = verdicts?;
    if !misses_ok {
        return None;
    }
    Some(
        manifest
            .files
            .iter()
            .zip(verdicts)
            .filter_map(|(check, (verdict, observed))| match verdict {
                FileVerdict::Candidate(kind) => Some(Candidate {
                    check,
                    kind,
                    observed,
                }),
                FileVerdict::Unchanged => None,
            })
            .collect(),
    )
}

fn file_verdict(
    check: &FileCheck<'_>,
    fixed: bool,
    ordinary_elf: Option<&bald_input_cache_format::Loaded<'_>>,
) -> Option<(FileVerdict, Option<MetadataIdentity>)> {
    if check.size == bald_input_cache_notes::directory::SIZE {
        return directory_verdict(check);
    }
    #[cfg(windows)]
    if !check.renamed
        && bald_input_name::path_note_time(std::path::Path::new(check.disk_path.as_ref()))
            .is_some_and(|(size, time)| size == check.size && time == check.time())
    {
        return Some((FileVerdict::Unchanged, None));
    }
    let Ok(metadata) = std::fs::metadata(check.disk_path.as_ref()) else {
        return None;
    };
    // A stream must be opened exactly once by its loader, never by cache inspection.
    if !metadata.is_file() {
        return None;
    }
    let identity = stat_id(&metadata);
    if !check.renamed
        && identity.size != check.size
        && ordinary_elf.is_some_and(|loaded| {
            bald_elf_archive_patch::resize::rejects_small_resize(
                loaded,
                check.cache_path,
                &check.disk_path,
                identity.size,
            )
        })
    {
        return None;
    }
    // Archives retain their authoritative selected-member inspection.
    if fixed && identity.size != check.size {
        let mut magic = [0; 4];
        if std::fs::File::open(check.disk_path.as_ref())
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic))
            .is_ok()
            && magic == [0xcf, 0xfa, 0xed, 0xfe]
        {
            return None;
        }
    }
    let time = note_time(&metadata);
    let verdict = if identity.size != check.size {
        FileVerdict::Candidate(CandidateKind::SizeChanged)
    } else if !check.renamed && time == check.time() {
        FileVerdict::Unchanged
    } else {
        FileVerdict::Candidate(CandidateKind::SameSize)
    };
    #[cfg(windows)]
    let (identity, verdict) = if matches!(verdict, FileVerdict::Candidate(_)) {
        use bald_input_cache_io::stat_file;
        let Some(opened) = std::fs::File::open(check.disk_path.as_ref())
            .ok()
            .and_then(|file| stat_file(&file))
        else {
            return None;
        };
        let kind = if opened.size != check.size {
            CandidateKind::SizeChanged
        } else {
            CandidateKind::SameSize
        };
        (opened, FileVerdict::Candidate(kind))
    } else {
        (identity, verdict)
    };
    Some((verdict, Some(identity)))
}

#[cold]
fn directory_verdict(check: &FileCheck<'_>) -> Option<(FileVerdict, Option<MetadataIdentity>)> {
    let listing =
        bald_input_cache_notes::directory::read(std::path::Path::new(&*check.disk_path)).ok()?;
    (!check.renamed && listing.hash != 0 && listing.hash == check.chash)
        .then_some((FileVerdict::Unchanged, None))
}
