//! Cache and output bookkeeping committed after a fast-relink proof is accepted.

use bald_fast_relink_plan::{CacheRenamePlan, CacheUpdatePlan, FastPatchPlan};
use bald_input_cache_format::{CacheHeader, CacheHeaderPatch};
use bald_input_cache_io::{stat_id, stat_path, touch_modified, write_at};
use bald_input_cache_patch::{PatchMode, PatchPlan};
use bald_input_cache_state::{
    CacheRef, CacheSession, mark_fast_relink_committed, sync_output_best_effort,
};

/// Accept a null-relink proof, apply its cache bookkeeping, and make the link
/// observable by bumping the output timestamp.
pub fn commit_null(cache: CacheRef<'_>, plan: &CacheUpdatePlan) -> std::io::Result<()> {
    let cache_file = cache
        .map(CacheSession::cache_path)
        .and_then(|path| std::fs::OpenOptions::new().write(true).open(path).ok());
    let mut fields_valid = false;
    if let Some(file) = &cache_file {
        fields_valid = write_cache_repairs(file, plan)
            && plan
                .rename
                .as_ref()
                .is_none_or(|rename| write_cache_rename_fields(file, rename));
    }

    if let Some(out) = cache.map(CacheSession::output_path) {
        touch_modified(out)?;
        if fields_valid && let (Some(file), Ok(metadata)) = (&cache_file, std::fs::metadata(out)) {
            let (_, mtime_ns, _, _) = stat_id(&metadata);
            // The output mtime is the null-link commit marker. Leave its old
            // value intact when an earlier field failed so the next run
            // rejects this cache instead of accepting a partial update.
            write_commit_marker_best_effort(file, CacheHeader::output_mtime_patch(mtime_ns));
        }
    }
    mark_fast_relink_committed(cache);
    Ok(())
}

/// Commit cache metadata after the caller successfully patched the output.
pub fn commit_patch(cache: CacheRef<'_>, plan: &FastPatchPlan) {
    mark_fast_relink_committed(cache);
    let Some(session) = cache else {
        return;
    };
    let (cache_path, out) = (session.cache_path(), session.output_path());
    // A writable mapping wins once the commit contains hundreds of fields,
    // but its setup is slower than a handful of pwrites. Keep the established
    // small-batch loop intact; the paired crossover sweep starts the mapped
    // route at 64 patched files.
    const MMAP_COMMIT_FILES: usize = 64;
    if plan.output.files.len() >= MMAP_COMMIT_FILES
        && commit_patch_mapped(cache, plan, cache_path, out)
    {
        return;
    }
    let Ok(file) = std::fs::OpenOptions::new().write(true).open(cache_path) else {
        return;
    };
    let fields_valid = write_cache_repairs(&file, &plan.cache)
        && write_patch_fields(&file, &plan.output)
        && plan
            .cache
            .rename
            .as_ref()
            .is_none_or(|rename| write_cache_rename_fields(&file, rename));
    if !fields_valid {
        return;
    }
    sync_output_best_effort(cache);
    if let Some((_, identity)) = stat_path(out) {
        // The output identity is the final commit marker. A failed write
        // leaves the previous identity in place and forces a safe miss.
        write_commit_marker_best_effort(&file, CacheHeader::output_identity_patch(identity));
    }
}

fn write_cache_repairs(file: &std::fs::File, plan: &CacheUpdatePlan) -> bool {
    // A torn repair can only leave an old timestamp, which re-runs the content
    // proof on the next invocation; it cannot produce an incorrect fast hit.
    let mut valid = true;
    for repair in &plan.repairs {
        let mtime_ns = repair.verified_mtime_ns.or_else(|| {
            std::fs::metadata(&repair.path)
                .ok()
                .map(|metadata| stat_id(&metadata).1)
        });
        let Some(mtime_ns) = mtime_ns else { continue };
        let bytes = mtime_ns.to_le_bytes();
        valid &= write_exact_at(file, &bytes, repair.note_mtime_off);
        if let Some(offset) = repair.entry_mtime_off {
            valid &= write_exact_at(file, &bytes, offset);
        }
    }
    valid
}

fn write_cache_rename_fields(file: &std::fs::File, plan: &CacheRenamePlan) -> bool {
    // Invalidate the only route which could interpret a partly-renamed
    // manifest. The strict hash still names the OLD command until every path
    // field is in place, and the relaxed hash is restored as the final marker.
    if !write_header_patch(file, &CacheHeader::rename_args_hash_patch(0)) {
        return false;
    }
    for (offset, path) in &plan.writes {
        if write_at(file, path.as_bytes(), *offset as u64).ok() != Some(path.len()) {
            return false;
        }
    }
    if !write_header_patch(file, &CacheHeader::args_hash_patch(plan.args_hash)) {
        return false;
    }
    write_header_patch(
        file,
        &CacheHeader::rename_args_hash_patch(plan.rename_args_hash),
    )
}

fn write_patch_fields(file: &std::fs::File, plan: &PatchPlan) -> bool {
    let mut valid = true;
    for patch_file in &plan.files {
        let mtime_ns = patch_file.verified_mtime_ns.or_else(|| {
            std::fs::metadata(&patch_file.path)
                .ok()
                .map(|metadata| stat_id(&metadata).1)
        });
        if let Some(mtime_ns) = mtime_ns {
            let bytes = mtime_ns.to_le_bytes();
            valid &= write_exact_at(file, &bytes, patch_file.note_mtime_off);
            valid &= write_exact_at(file, &bytes, patch_file.entry_mtime_off);
        }
        valid &= write_exact_at(
            file,
            &patch_file.new_chash.to_le_bytes(),
            patch_file.note_chash_off,
        );
        valid &= write_exact_at(
            file,
            &(patch_file.data.len() as u64).to_le_bytes(),
            patch_file.note_size_off,
        );
        for &(offset, value) in &patch_file.symsize_commits {
            valid &= write_exact_at(file, &value.to_le_bytes(), offset);
        }
        for section in &patch_file.secs {
            valid &= write_exact_at(
                file,
                &section.new_sechash.to_le_bytes(),
                section.sechash_field_off,
            );
            valid &= write_exact_at(
                file,
                &section.new_winhash.to_le_bytes(),
                section.winhash_field_off,
            );
            if let PatchMode::Resize {
                snapshot_file_off,
                new_rela,
                ..
            } = &section.mode
            {
                // The snapshot must describe the current relocation offsets
                // so the next drift transplants from the right places.
                valid &= write_exact_at(file, new_rela, *snapshot_file_off);
            }
        }
    }
    valid
}

fn write_exact_at(file: &std::fs::File, bytes: &[u8], offset: usize) -> bool {
    write_at(file, bytes, offset as u64).ok() == Some(bytes.len())
}

#[inline(never)]
fn commit_patch_mapped(
    cache_session: CacheRef<'_>,
    plan: &FastPatchPlan,
    cache_path: &std::path::Path,
    out: &std::path::Path,
) -> bool {
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(cache_path)
    else {
        return false;
    };
    let Ok(mut cache) = (unsafe { memmap2::MmapMut::map_mut(&file) }) else {
        return false;
    };
    let mut write_field = |offset: usize, bytes: &[u8]| -> bool {
        let Some(end) = offset.checked_add(bytes.len()) else {
            return false;
        };
        let Some(destination) = cache.get_mut(offset..end) else {
            return false;
        };
        destination.copy_from_slice(bytes);
        true
    };
    let mut fields_valid = true;
    for repair in &plan.cache.repairs {
        let mtime_ns = repair.verified_mtime_ns.or_else(|| {
            std::fs::metadata(&repair.path)
                .ok()
                .map(|metadata| stat_id(&metadata).1)
        });
        if let Some(mtime_ns) = mtime_ns {
            let bytes = mtime_ns.to_le_bytes();
            fields_valid &= write_field(repair.note_mtime_off, &bytes);
            if let Some(offset) = repair.entry_mtime_off {
                fields_valid &= write_field(offset, &bytes);
            }
        }
    }
    for patch_file in &plan.output.files {
        let mtime_ns = patch_file.verified_mtime_ns.or_else(|| {
            std::fs::metadata(&patch_file.path)
                .ok()
                .map(|metadata| stat_id(&metadata).1)
        });
        if let Some(mtime_ns) = mtime_ns {
            let bytes = mtime_ns.to_le_bytes();
            fields_valid &= write_field(patch_file.note_mtime_off, &bytes);
            fields_valid &= write_field(patch_file.entry_mtime_off, &bytes);
        }
        fields_valid &= write_field(
            patch_file.note_chash_off,
            &patch_file.new_chash.to_le_bytes(),
        );
        fields_valid &= write_field(
            patch_file.note_size_off,
            &(patch_file.data.len() as u64).to_le_bytes(),
        );
        for &(offset, value) in &patch_file.symsize_commits {
            fields_valid &= write_field(offset, &value.to_le_bytes());
        }
        for section in &patch_file.secs {
            fields_valid &= write_field(
                section.sechash_field_off,
                &section.new_sechash.to_le_bytes(),
            );
            fields_valid &= write_field(
                section.winhash_field_off,
                &section.new_winhash.to_le_bytes(),
            );
            if let PatchMode::Resize {
                snapshot_file_off,
                new_rela,
                ..
            } = &section.mode
            {
                fields_valid &= write_field(*snapshot_file_off, new_rela);
            }
        }
    }
    if let Some(rename) = &plan.cache.rename {
        let invalid = CacheHeader::rename_args_hash_patch(0);
        fields_valid &= write_field(invalid.offset(), invalid.bytes());
        for (offset, path) in &rename.writes {
            fields_valid &= write_field(*offset, path.as_bytes());
        }
        let args = CacheHeader::args_hash_patch(rename.args_hash);
        fields_valid &= write_field(args.offset(), args.bytes());
        let rename_args = CacheHeader::rename_args_hash_patch(rename.rename_args_hash);
        fields_valid &= write_field(rename_args.offset(), rename_args.bytes());
    }
    sync_output_best_effort(cache_session);
    if fields_valid && let Some((_, identity)) = stat_path(out) {
        // The output identity is the commit marker. Write it after every
        // per-input field so a rejected/truncated cache mapping leaves the
        // old identity behind and forces a safe full link next time.
        let marker = CacheHeader::output_identity_patch(identity);
        let _marker_written = write_field(marker.offset(), marker.bytes());
    }
    // No flush: readers observe coherent page-cache contents, and stale state
    // after a crash only disables the fast path.
    true
}

fn write_header_patch<const N: usize>(file: &std::fs::File, patch: &CacheHeaderPatch<N>) -> bool {
    write_exact_at(file, patch.bytes(), patch.offset())
}

fn write_commit_marker_best_effort<const N: usize>(
    file: &std::fs::File,
    patch: CacheHeaderPatch<N>,
) {
    // A failure leaves the old identity in place, which safely rejects the
    // cache on the next invocation.
    let _marker_written = write_header_patch(file, &patch);
}
