use crate::manifest::{FileCheck, InputManifest};
use bald_input_cache_state::{StatIdentity, stat_id};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum CandidateKind {
    SameSize,
    SizeChanged,
}

pub(crate) struct Candidate<'a> {
    pub check: &'a FileCheck,
    pub kind: CandidateKind,
    /// Populated by the parallel sweep so candidate inspection can prove a
    /// stable file-handle read without serially re-statting the batch.
    pub observed: Option<StatIdentity>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum FileVerdict {
    Unchanged,
    Candidate(CandidateKind),
    Error,
}

pub(crate) fn sweep(manifest: &InputManifest) -> Option<Vec<Candidate<'_>>> {
    // One statx per input dominates large null links, so large manifests use
    // the existing Rayon pool. Small lists stay serial to avoid wakeup cost.
    let parallel = manifest.files.len() >= 64;
    let (verdicts, misses_ok): (Vec<_>, bool) = if parallel {
        use rayon::prelude::*;
        (
            manifest.files.par_iter().map(file_verdict).collect(),
            manifest
                .misses
                .par_iter()
                .all(|path| !std::path::Path::new(path).exists()),
        )
    } else {
        (
            manifest
                .files
                .iter()
                // Serial candidate inspection intentionally performs its own
                // read/stat path, preserving the cheaper small-link behavior.
                .map(|check| (file_verdict(check).0, None))
                .collect(),
            manifest
                .misses
                .iter()
                .all(|path| !std::path::Path::new(path).exists()),
        )
    };
    if !misses_ok
        || verdicts
            .iter()
            .any(|(verdict, _)| *verdict == FileVerdict::Error)
    {
        fast_debug!("miss reappeared or stat error");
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

fn file_verdict(check: &FileCheck) -> (FileVerdict, Option<StatIdentity>) {
    let Ok(metadata) = std::fs::metadata(check.path) else {
        return (FileVerdict::Error, None);
    };
    let identity = stat_id(&metadata);
    let verdict = if identity.0 != check.size {
        FileVerdict::Candidate(CandidateKind::SizeChanged)
    } else if !check.renamed && identity.1 == check.mtime_ns {
        FileVerdict::Unchanged
    } else {
        FileVerdict::Candidate(CandidateKind::SameSize)
    };
    #[cfg(windows)]
    let (identity, verdict) = if matches!(verdict, FileVerdict::Candidate(_)) {
        use bald_input_cache_state::stat_file;
        let Some(opened) = std::fs::File::open(check.path)
            .ok()
            .and_then(|file| stat_file(&file))
        else {
            return (FileVerdict::Error, None);
        };
        let kind = if opened.0 != check.size {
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
