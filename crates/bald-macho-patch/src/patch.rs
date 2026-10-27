//! Prove that a relink only changes plain section bytes, and write them
//! into the existing output.

use bald_fast_relink_plan::ForeignChanges;
use bald_input_cache_state::CacheCommit;
use bald_input_load::InputContext;
use bald_macho_patch_snapshot::path_beside;
use bald_output_io::OutputTransaction;
#[cfg(target_os = "macos")]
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
    #[cfg(target_os = "macos")]
    {
        let prepared = std::sync::Mutex::new(None);
        let plan = {
            let early = |file: &std::fs::File, writes: &[(usize, &[u8])]| {
                let Some(ready) = prepare_dense(request, file, writes) else {
                    return false;
                };
                *prepared.lock().unwrap_or_else(|e| e.into_inner()) = Some(ready);
                true
            };
            bald_macho_patch_proof::prove(
                request.context,
                cache_path,
                request.output,
                changes,
                false,
                Some(&early),
            )?
        };
        commit_prepared(
            request,
            changes,
            plan,
            prepared.into_inner().unwrap_or_else(|e| e.into_inner()),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let plan = bald_macho_patch_proof::prove(
            request.context,
            cache_path,
            request.output,
            changes,
            false,
            None,
        )?;
        commit(request, changes, plan)
    }
}

#[cfg(target_os = "macos")]
fn prepare_dense(
    request: &PatchRequest<'_, '_, '_>,
    source: &std::fs::File,
    writes: &[(usize, &[u8])],
) -> Option<bald_output_clone::Ready> {
    // Coarse clocks retain the established output-digest proof and writer.
    if bald_input_cache_io::output_digest::needed(source) {
        return None;
    }
    let pending =
        bald_output_io::prepare_signed_patch(request.output, None, request.transaction).ok()??;
    let ready = pending.finish().ok()??;
    let ranges: Vec<_> = writes
        .iter()
        .map(|&(at, bytes)| (at as u64, bytes))
        .collect();
    bald_output_clone::rewrite(ready.file(), source, &ranges, source.metadata().ok()?.len())
        .ok()?;
    Some(ready)
}

pub(crate) fn commit(
    request: &PatchRequest<'_, '_, '_>,
    changes: &ForeignChanges,
    plan: bald_macho_patch_proof::Plan<'_>,
) -> Result<(), String> {
    commit_prepared(request, changes, plan, None)
}

fn commit_prepared(
    request: &PatchRequest<'_, '_, '_>,
    changes: &ForeignChanges,
    plan: bald_macho_patch_proof::Plan<'_>,
    prepared: Option<bald_output_clone::Ready>,
) -> Result<(), String> {
    let snapshot_path = path_beside(request.cache.cache_path().ok_or("no relink cache")?);
    let bald_macho_patch_proof::Plan {
        source: file,
        mut snapshot,
        writes,
        uuid,
        code_limit,
        zeros,
        prewritten,
        ..
    } = plan;
    #[cfg(not(target_os = "macos"))]
    let _ = (zeros, prewritten);
    let dense = cfg!(target_os = "macos")
        && code_limit >= 64 << 10
        && writes.iter().map(|(_, bytes)| bytes.len()).sum::<usize>() > code_limit / 4;
    if prepared.is_some() != prewritten.is_some() {
        return Err("the private body does not match its signed plan".into());
    }
    let replacement = if let Some(ready) = prepared {
        bald_output_io::adopt_prepared_artifact(request.output, ready, request.transaction)
            .map(Some)
    } else if dense {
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
            .filter(|(at, bytes)| {
                prewritten.is_none_or(|(start, end)| {
                    *at >= code_limit || (*at < end && at + bytes.len() > start)
                })
            })
            .map(|(at, bytes)| (*at as u64, bytes.as_ref()))
            .collect();
        let len = file.metadata().map_err(|error| error.to_string())?.len();
        let written = if prewritten.is_some() {
            ranges
                .iter()
                .try_for_each(|&(at, bytes)| file.write_all_at(bytes, at))
        } else if dense {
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
    bald_output_patch_write::write_ranges(
        file,
        writes
            .iter()
            .map(|(at, bytes)| (*at as u64, bytes.as_ref())),
        None,
    )
    .map_err(|_| String::from("the output cannot be written"))?;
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
