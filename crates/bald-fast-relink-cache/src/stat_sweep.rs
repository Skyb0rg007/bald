use crate::manifest::{FileCheck, InputManifest};
use bald_input_cache_io::stat_id;
use bald_input_name::{MetadataIdentity, note_time};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum CandidateKind {
    SameSize,
    SizeChanged,
}

pub(crate) struct Candidate<'a, 'link> {
    pub check: &'a FileCheck<'link>,
    pub kind: CandidateKind,
    /// Populated by the parallel sweep so candidate inspection can prove a
    /// stable file-handle read without serially re-statting the batch.
    pub observed: Option<MetadataIdentity>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum FileVerdict {
    Unchanged,
    Candidate(CandidateKind),
    Error,
}

pub(crate) fn sweep<'a, 'link>(
    manifest: &'a InputManifest<'link>,
) -> Option<Vec<Candidate<'a, 'link>>> {
    // One statx per input dominates large null links, so large manifests use
    // the existing Rayon pool. Small lists stay serial to avoid wakeup cost.
    let parallel =
        bald_performance_policy::fast_relink::PRODUCTION.parallel_stat_sweep(manifest.files.len());
    let (verdicts, misses_ok): (Vec<_>, bool) = if parallel {
        use rayon::prelude::*;
        (
            manifest.files.par_iter().map(file_verdict).collect(),
            manifest
                .misses
                .par_iter()
                .all(|path| !std::path::Path::new(path.as_ref()).exists()),
        )
    } else {
        (
            manifest
                .files
                .iter()
                // Keep the observed size for budget accounting. Serial reads
                // still perform their own stable file-handle proof.
                .map(file_verdict)
                .collect(),
            manifest
                .misses
                .iter()
                .all(|path| !std::path::Path::new(path.as_ref()).exists()),
        )
    };
    if !misses_ok
        || verdicts
            .iter()
            .any(|(verdict, _)| *verdict == FileVerdict::Error)
    {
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
                FileVerdict::Unchanged | FileVerdict::Error => None,
            })
            .collect(),
    )
}

fn file_verdict(check: &FileCheck<'_>) -> (FileVerdict, Option<MetadataIdentity>) {
    // Windows opens a file to stat it; an unchanged input needs only its
    // attributes by path.
    #[cfg(windows)]
    if !check.renamed
        && bald_input_name::path_note_time(std::path::Path::new(check.disk_path.as_ref()))
            .is_some_and(|(size, time)| size == check.size && time == check.time())
    {
        return (FileVerdict::Unchanged, None);
    }
    let Ok(metadata) = std::fs::metadata(check.disk_path.as_ref()) else {
        return (FileVerdict::Error, None);
    };
    let identity = stat_id(&metadata);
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
            return (FileVerdict::Error, None);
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
    (verdict, Some(identity))
}
