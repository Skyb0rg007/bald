//! Prove that a relink only changes plain section bytes, and write them
//! into the existing output.

use bald_fast_relink_plan::ForeignChanges;
use bald_input_cache_state::CacheCommit;
use bald_input_load::InputContext;
use bald_macho_patch_snapshot::path_beside;
use bald_output_io::OutputTransaction;
#[cfg(not(target_os = "macos"))]
use std::os::unix::fs::FileExt as _;
use std::path::Path;

pub struct PatchRequest<'a, 'link, 'cache> {
    pub context: &'a InputContext<'link>,
    pub cache: CacheCommit<'cache>,
    pub output: &'a Path,
    pub transaction: &'a OutputTransaction,
}

/// Patch the output for `changes` and commit the cache, or say why the
/// link must run in full. Nothing is written unless every change is proven.
pub fn patch(request: &PatchRequest<'_, '_, '_>, changes: &ForeignChanges) -> Result<(), String> {
    let cache_path = request.cache.cache_path().ok_or("no relink cache")?;
    let plan =
        bald_macho_patch_proof::prove(request.context, cache_path, request.output, changes, false)?;
    commit(request, changes, plan)
}

pub(crate) fn commit(
    request: &PatchRequest<'_, '_, '_>,
    changes: &ForeignChanges,
    plan: bald_macho_patch_proof::Plan<'_>,
) -> Result<(), String> {
    let snapshot_path = path_beside(request.cache.cache_path().ok_or("no relink cache")?);
    let bald_macho_patch_proof::Plan {
        source: file,
        mut snapshot,
        writes,
        uuid,
        code_limit,
        zeros,
        ..
    } = plan;
    #[cfg(not(target_os = "macos"))]
    let _ = zeros;
    let dense = cfg!(target_os = "macos")
        && code_limit > 2 << 20
        && writes.iter().map(|(_, bytes)| bytes.len()).sum::<usize>() > code_limit / 4;
    let replacement = if dense {
        bald_output_io::fresh_signed_patch(request.output, request.transaction).map(Some)
    } else {
        bald_output_io::stage_signed_patch(request.output, &file, request.transaction)
    }
    .map_err(|error| format!("the output cannot be staged: {error}"))?;
    let source = &file;
    let file = replacement.as_ref().unwrap_or(source);
    #[cfg(target_os = "macos")]
    {
        let ranges: Vec<_> = writes
            .iter()
            .map(|(at, bytes)| (*at as u64, bytes.as_ref()))
            .collect();
        let len = file.metadata().map_err(|error| error.to_string())?.len();
        let written = if dense {
            bald_output_clone::rewrite_with_zeros(
                file,
                source,
                &ranges,
                source.metadata().map_err(|e| e.to_string())?.len(),
                &zeros,
            )
        } else {
            bald_output_clone::write(file, source, &ranges, len)
        };
        written.map_err(|error| format!("cannot write the signed patch: {error}"))?;
    }
    #[cfg(not(target_os = "macos"))]
    for (at, bytes) in &writes {
        file.write_all_at(bytes, *at as u64)
            .map_err(|_| String::from("the output cannot be written"))?;
    }
    // Borrowed pages were signed before the output writer read them again.
    // Do not publish if their input identity moved during that interval.
    if writes
        .iter()
        .any(|(_, bytes)| matches!(bytes, std::borrow::Cow::Borrowed(_)))
        && !borrowed_inputs_unchanged(request.context, changes)
    {
        return Err("a borrowed patch input changed before publication".into());
    }
    request
        .transaction
        .publish()
        .map_err(|error| format!("the output cannot be published: {error}"))?;
    bald_input_cache_io::touch_modified(request.output)
        .map_err(|_| String::from("the output cannot be touched"))?;
    let dirty: Vec<_> = (writes.iter())
        .map(|(at, bytes)| *at..at + bytes.len())
        .collect();
    bald_fast_relink_commit::commit_foreign(request.cache, changes, &dirty);
    snapshot.uuid = uuid;
    request.context.defer(move |_| {
        if snapshot.save(&snapshot_path).is_none() {
            let _ = std::fs::remove_file(&snapshot_path);
        }
    });
    Ok(())
}

/// Guard inputs read again after signing borrowed pages.
pub fn borrowed_inputs_unchanged(
    context: &bald_input_load::InputContext<'_>,
    changes: &ForeignChanges,
) -> bool {
    changes.files.iter().all(|input| {
        input_unchanged(
            &context.resolve(Path::new(&input.path)),
            input.data.len(),
            input.read_time,
        )
    })
}

fn input_unchanged(path: &Path, size: usize, time: Option<bald_input_name::NoteTime>) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|md| md.len() == size as u64 && time == Some(bald_input_name::note_time(&md)))
}

#[cfg(test)]
mod tests {
    use super::input_unchanged;
    use std::io::Write as _;

    #[test]
    fn borrowed_input_publication_requires_the_inspected_identity() {
        let mut input = tempfile::NamedTempFile::new().unwrap();
        input.write_all(&[1; 37]).unwrap();
        let metadata = input.as_file().metadata().unwrap();
        let observed = Some(bald_input_name::note_time(&metadata));
        assert!(input_unchanged(input.path(), 37, observed));
        assert!(!input_unchanged(input.path(), 37, None));
        assert!(!input_unchanged(input.path(), 36, observed));
        let later = metadata.modified().unwrap() + std::time::Duration::from_secs(1);
        input
            .as_file()
            .set_times(std::fs::FileTimes::new().set_modified(later))
            .unwrap();
        assert!(!input_unchanged(input.path(), 37, observed));
        let latest = Some(bald_input_name::note_time(
            &input.as_file().metadata().unwrap(),
        ));
        input.as_file().set_len(38).unwrap();
        assert!(!input_unchanged(input.path(), 37, latest));
    }
}
