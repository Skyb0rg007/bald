//! Cache and output bookkeeping committed after a fast-relink proof is accepted.

use bald_fast_relink_plan::{CacheRenamePlan, CacheUpdatePlan, FastPatchPlan, ForeignChanges};
use bald_input_cache_format::{
    CacheEntryRecord, CacheHeader, CacheHeaderPatch, CacheOutputIdentity, OUTPUT_DIGEST_LEN,
};
use bald_input_cache_io::output_digest::seal;
use bald_input_cache_io::{
    open_loaded_cache, stat_id, stat_path, touch_modified, write_all_at, write_at,
};
use bald_input_cache_notes::note_stamp_field_offset;
use bald_input_cache_patch::{BuildIdDescriptor, PatchMode, PatchPlan};
use bald_input_cache_state::{CacheCommit, mark_fast_relink_committed, output_digests};
use bald_input_cache_store::settle_output_best_effort;
use bald_input_name::NoteTime;

/// Accept a null-relink proof, apply its cache bookkeeping, and make the link
/// observable by bumping the output timestamp.
pub fn commit_null(cache: CacheCommit<'_>, plan: &CacheUpdatePlan) -> std::io::Result<()> {
    if plan.code_root.is_some() {
        return Err(std::io::Error::other("code state requires a patch commit"));
    }
    let cache_file = loaded_cache_file(cache);
    let mut fields_valid = false;
    if let Some(file) = &cache_file {
        fields_valid = write_repair_fields(plan, &mut |offset, bytes| {
            write_exact_at(file, bytes, offset)
        }) && plan
            .rename
            .as_ref()
            .is_none_or(|rename| write_cache_rename_fields(file, rename))
            && ((plan.repairs.is_empty() && plan.rename.is_none()) || reseal_notes(file));
    }

    if let Some(out) = cache.output_path() {
        touch_modified(out)?;
        if fields_valid && plan.output_restored {
            // clonefile restores the contents into a new inode. Times alone
            // would leave the cache naming the deleted output, rejecting the
            // next null or patch even though this restoration was proven.
            if let (Some(file), Some(identity)) = (&cache_file, patched_identity(cache, out, None))
            {
                write_commit_marker_best_effort(file, CacheHeader::output_identity_patch(identity));
            }
        } else if fields_valid
            && let (Some(file), Ok(metadata)) = (&cache_file, std::fs::metadata(out))
        {
            let mtime_ns = stat_id(&metadata).mtime_ns;
            let ctime_ns = bald_input_name::change_time_ns(&metadata);
            // The output times are the null-link commit marker. Leave their
            // old values intact when an earlier field failed so the next run
            // rejects this cache instead of accepting a partial update.
            write_commit_marker_best_effort(
                file,
                CacheHeader::output_times_patch(mtime_ns, ctime_ns),
            );
        }
    }
    mark_fast_relink_committed(cache);
    Ok(())
}

/// Commit cache metadata after the caller successfully patched the output.
pub fn commit_patch(cache: CacheCommit<'_>, plan: &FastPatchPlan) {
    mark_fast_relink_committed(cache);
    let Some(out) = cache.output_path() else {
        return;
    };
    // A writable mapping wins once the commit contains hundreds of fields,
    // but its setup is slower than a handful of pwrites. Keep the established
    // small-batch loop intact; the paired crossover sweep starts the mapped
    // route at 64 patched files.
    if bald_performance_policy::fast_relink::PRODUCTION.mapped_commit(plan.output.files.len())
        && commit_patch_mapped(cache, plan, out)
    {
        return;
    }
    let Some(file) = loaded_cache_file(cache) else {
        return;
    };
    let mut write = |offset, bytes: &[u8]| write_exact_at(&file, bytes, offset);
    let fields_valid = disown_code_state(cache, &plan.cache, &mut write)
        && write_repair_fields(&plan.cache, &mut write)
        && write_patch_fields(&plan.output, &mut write)
        && plan
            .cache
            .rename
            .as_ref()
            .is_none_or(|rename| write_cache_rename_fields(&file, rename))
        && reseal_notes(&file)
        && write_code_root(&plan.cache, &mut write);
    if !fields_valid {
        return;
    }
    settle_output_best_effort(cache);
    crash_point();
    if let Some(identity) = patched_identity(cache, out, plan.output.build_id) {
        // The output identity is the final commit marker. A failed write
        // leaves the previous identity in place and forces a safe miss.
        write_commit_marker_best_effort(&file, CacheHeader::output_identity_patch(identity));
    }
}

/// Commit cache metadata after a format patched its own output from a
/// [`ForeignChanges`] proof, rewriting the byte ranges `dirty` of it. The
/// output identity is written last, so a torn update can only force a later
/// full link.
pub fn commit_foreign(
    cache: CacheCommit<'_>,
    plan: &ForeignChanges,
    dirty: &[std::ops::Range<usize>],
) {
    mark_fast_relink_committed(cache);
    let Some(out) = cache.output_path() else {
        return;
    };
    let Some(file) = loaded_cache_file(cache) else {
        return;
    };
    // Match the established ELF batch policy while retaining the final
    // output-identity commit marker and notes checksum ordering below.
    let mut mapped = (cfg!(target_os = "macos")
        && plan.cache.rename.is_none()
        && bald_performance_policy::fast_relink::PRODUCTION.mapped_commit(plan.files.len()))
    .then(|| {
        // SAFETY: the same transaction-owned cache as the existing mapped
        // ELF commit. Fields are copied before checksum and marker writes.
        unsafe { memmap2::MmapMut::map_mut(&file) }.ok()
    })
    .flatten();
    let mut write = |offset, bytes: &[u8]| match mapped.as_mut() {
        Some(bytes_out) => write_field(bytes_out, offset, bytes),
        None => write_exact_at(&file, bytes, offset),
    };
    let mut fields_valid = disown_code_state(cache, &plan.cache, &mut write)
        && write_repair_fields(&plan.cache, &mut write);
    for input in &plan.files {
        if let Some(time) = input.verified_time {
            fields_valid &= write_note_time(&mut write, input.note_mtime_off, time);
        }
        fields_valid &= write(input.note_chash_off, &input.content_hash.to_le_bytes());
        fields_valid &= write(
            input.note_size_off,
            &(input.data.len() as u64).to_le_bytes(),
        );
    }
    fields_valid &= plan
        .cache
        .rename
        .as_ref()
        .is_none_or(|rename| write_cache_rename_fields(&file, rename));
    drop(mapped);
    let mut write = |offset, bytes: &[u8]| write_exact_at(&file, bytes, offset);
    if !fields_valid || !reseal_notes(&file) || !write_code_root(&plan.cache, &mut write) {
        return;
    }
    if let Some(digests) = output_digests(cache.read()) {
        digests.note_patched(out, dirty);
    }
    settle_output_best_effort(cache);
    crash_point();
    if let Some(identity) = patched_identity(cache, out, None) {
        write_commit_marker_best_effort(&file, CacheHeader::output_identity_patch(identity));
    }
}

/// The patched output's identity, with the digest a coarse filesystem's
/// times need (see `output_digest::seal`): the build ID the patch rewrote,
/// if it is one, or else the digest noted as it patched, or a hash of the
/// output.
pub fn patched_identity(
    cache: CacheCommit<'_>,
    out: &std::path::Path,
    build_id: Option<BuildIdDescriptor>,
) -> Option<CacheOutputIdentity> {
    let (md, identity) = stat_path(out)?;
    let build_id_at = build_id
        .filter(|id| id.len as usize == OUTPUT_DIGEST_LEN)
        .map(|id| id.output_offset);
    Some(seal(
        CacheOutputIdentity::of(&md, identity),
        out,
        build_id_at,
        output_digests(cache.read()),
    ))
}

/// The cache this link loaded, opened for in-place updates while its path
/// still names it (see `open_loaded_cache`).
pub fn loaded_cache_file(cache: CacheCommit<'_>) -> Option<std::fs::File> {
    let loaded = cache.read().loaded()?;
    open_loaded_cache(cache.cache_path()?, loaded.file)
}

/// Write a note's mtime and the stamp beside it.
fn write_note_time(
    write: &mut impl FnMut(usize, &[u8]) -> bool,
    note_mtime_off: usize,
    time: NoteTime,
) -> bool {
    write(note_mtime_off, &time.mtime_ns.to_le_bytes())
        & write(
            note_stamp_field_offset(note_mtime_off),
            &time.stamp.to_le_bytes(),
        )
}

fn write_entry_time(
    write: &mut impl FnMut(usize, &[u8]) -> bool,
    entry_mtime_off: usize,
    time: NoteTime,
) -> bool {
    write(entry_mtime_off, &time.mtime_ns.to_le_bytes())
        & write(
            CacheEntryRecord::stamp_field_offset(entry_mtime_off),
            &time.stamp.to_le_bytes(),
        )
}

/// Write each repaired input timestamp through `write(offset, bytes)`.
fn write_repair_fields(
    plan: &CacheUpdatePlan,
    write: &mut impl FnMut(usize, &[u8]) -> bool,
) -> bool {
    // A torn repair can only leave an old timestamp, which re-runs the content
    // proof on the next invocation; it cannot produce an incorrect fast hit.
    let mut valid = true;
    for repair in &plan.repairs {
        let Some(time) = repair.verified_time else {
            continue;
        };
        valid &= write_note_time(write, repair.note_mtime_off, time);
        if let Some(offset) = repair.entry_mtime_off {
            valid &= write_entry_time(write, offset, time);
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
    for &(offset, check) in &plan.key_checks {
        if !write_exact_at(file, &check.to_le_bytes(), offset) {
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

/// Write each patched input's cache fields through `write(offset, bytes)`.
fn write_patch_fields(plan: &PatchPlan, write: &mut impl FnMut(usize, &[u8]) -> bool) -> bool {
    let mut valid = true;
    for patch_file in &plan.files {
        if let Some(time) = patch_file.verified_time {
            valid &= write_note_time(write, patch_file.note_mtime_off, time);
            valid &= write_entry_time(write, patch_file.entry_mtime_off, time);
        }
        valid &= write(
            patch_file.note_chash_off,
            &patch_file.new_chash.to_le_bytes(),
        );
        valid &= write(
            CacheEntryRecord::patch_check_field_offset(patch_file.entry_mtime_off),
            &patch_file.new_patch_check.to_le_bytes(),
        );
        valid &= write(
            patch_file.note_size_off,
            &patch_file.input_size.to_le_bytes(),
        );
        for (offset, check) in &patch_file.additional_checks {
            valid &= write(*offset, &check.to_le_bytes());
        }
        for commit in &patch_file.symsize_commits {
            valid &= write(commit.cache_offset, &commit.size.to_le_bytes());
        }
        for section in &patch_file.secs {
            if let Some(offset) = section.sechash_field_off {
                valid &= write(offset, &section.new_sechash.to_le_bytes());
            }
            if let Some(offset) = section.winhash_field_off {
                valid &= write(offset, &section.new_winhash.to_le_bytes());
            }
            if let PatchMode::Resize {
                snapshot_file_off,
                new_rela,
                ..
            } = &section.mode
            {
                // The snapshot must describe the current relocation offsets
                // so the next drift transplants from the right places.
                valid &= write(*snapshot_file_off, new_rela);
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
    cache_session: CacheCommit<'_>,
    plan: &FastPatchPlan,
    out: &std::path::Path,
) -> bool {
    let Some(file) = loaded_cache_file(cache_session) else {
        return false;
    };
    let Ok(mut cache) = (unsafe { memmap2::MmapMut::map_mut(&file) }) else {
        return false;
    };
    let mut write = |offset: usize, bytes: &[u8]| write_field(&mut cache, offset, bytes);
    if !disown_code_state(cache_session, &plan.cache, &mut write) {
        return true;
    }
    let mut fields_valid = write_repair_fields(&plan.cache, &mut write);
    fields_valid &= write_patch_fields(&plan.output, &mut write);
    if let Some(rename) = &plan.cache.rename {
        let invalid = CacheHeader::rename_args_hash_patch(0);
        fields_valid &= write(invalid.offset(), invalid.bytes());
        for (offset, path) in &rename.writes {
            fields_valid &= write(*offset, path.as_bytes());
        }
        for &(offset, check) in &rename.key_checks {
            fields_valid &= write(offset, &check.to_le_bytes());
        }
        let args = CacheHeader::args_hash_patch(rename.args_hash);
        fields_valid &= write(args.offset(), args.bytes());
        let rename_args = CacheHeader::rename_args_hash_patch(rename.rename_args_hash);
        fields_valid &= write(rename_args.offset(), rename_args.bytes());
    }
    fields_valid &= bald_input_cache_format::seal_notes(&mut cache).is_some();
    fields_valid &= write_code_root(&plan.cache, &mut |offset, bytes| {
        write_field(&mut cache, offset, bytes)
    });
    settle_output_best_effort(cache_session);
    crash_point();
    if fields_valid
        && let Some(identity) = patched_identity(cache_session, out, plan.output.build_id)
    {
        // The output identity is the commit marker. Write it after every
        // per-input field so a rejected/truncated cache mapping leaves the
        // old identity behind and forces a safe full link next time.
        let marker = CacheHeader::output_identity_patch(identity);
        let _marker_written = write_field(&mut cache, marker.offset(), marker.bytes());
    }
    // No flush: readers observe coherent page-cache contents, and stale state
    // after a crash only disables the fast path.
    true
}

fn write_field(cache: &mut [u8], offset: usize, bytes: &[u8]) -> bool {
    let Some(end) = offset.checked_add(bytes.len()) else {
        return false;
    };
    let Some(destination) = cache.get_mut(offset..end) else {
        return false;
    };
    destination.copy_from_slice(bytes);
    true
}

/// Abort here when a test asks (`bald_env::commit_crash`): everything but
/// the commit marker is written, the riskiest point for a crash.
pub fn crash_point() {
    if bald_env::commit_crash() {
        std::process::abort();
    }
}

/// Rewrite the notes check after note fields changed in `file`, a cache
/// opened for in-place updates; false leaves the cache to fail its check.
pub fn reseal_notes(file: &std::fs::File) -> bool {
    let read = |offset: usize, len: usize| {
        let mut bytes = vec![0u8; len];
        bald_input_cache_io::read_exact_at(file, &mut bytes, offset as u64)
            .ok()
            .map(|()| bytes)
    };
    let Some((offset, len)) = read(0, CacheHeader::PREFIX_LEN)
        .as_deref()
        .and_then(CacheHeader::notes_span)
    else {
        return false;
    };
    read(offset, len)
        .is_some_and(|notes| write_header_patch(file, &CacheHeader::notes_check_patch(&notes)))
}

fn write_header_patch<const N: usize>(file: &std::fs::File, patch: &CacheHeaderPatch<N>) -> bool {
    write_header(file, patch).is_ok()
}

/// Write a cache header field, as `patch` describes it, to `file`, a cache
/// opened for in-place updates (`loaded_cache_file`).
pub fn write_header<const N: usize>(
    file: &std::fs::File,
    patch: &CacheHeaderPatch<N>,
) -> std::io::Result<()> {
    write_all_at(file, patch.bytes(), patch.offset() as u64)
}

fn write_commit_marker_best_effort<const N: usize>(
    file: &std::fs::File,
    patch: CacheHeaderPatch<N>,
) {
    // A failure leaves the old identity in place, which safely rejects the
    // cache on the next invocation.
    let _marker_written = write_header_patch(file, &patch);
}

// A root is published only while the cache is disowned. The final output
// identity commits both input fields and the root, including on coarse clocks.
fn disown_code_state(
    cache: CacheCommit<'_>,
    plan: &CacheUpdatePlan,
    write: &mut impl FnMut(usize, &[u8]) -> bool,
) -> bool {
    if plan.code_root.is_none() {
        return true;
    }
    let Some(loaded) = cache.read().loaded() else {
        return false;
    };
    let patch = CacheHeader::output_identity_patch(loaded.output().disowned());
    write(patch.offset(), patch.bytes())
}
fn write_code_root(plan: &CacheUpdatePlan, write: &mut impl FnMut(usize, &[u8]) -> bool) -> bool {
    plan.code_root.is_none_or(|root| {
        let patch = CacheHeader::code_root_patch(root);
        write(patch.offset(), patch.bytes())
    })
}
