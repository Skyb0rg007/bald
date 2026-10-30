//! Cache and output bookkeeping committed after a fast-relink proof is accepted.

pub mod transaction;

use bald_fast_relink_plan::{CacheRenamePlan, CacheUpdatePlan, FastPatchPlan, ForeignChanges};
use bald_input_cache_format::{
    CacheEntryRecord, CacheHeader, CacheHeaderPatch, CacheOutputIdentity, OUTPUT_DIGEST_LEN,
};
use bald_input_cache_io::output_digest::seal;
use bald_input_cache_io::{stat_id, stat_path, touch_modified, write_at};
use bald_input_cache_notes::note_stamp_field_offset;
use bald_input_cache_patch::{BuildIdDescriptor, PatchMode, PatchPlan};
use bald_input_cache_state::{CacheCommit, mark_fast_relink_committed, output_digests};
use bald_input_cache_store::settle_output_best_effort;
use bald_input_name::NoteTime;
use transaction::Transaction;

/// Accept a null-relink proof, apply its cache bookkeeping, and make the link
/// observable by bumping the output timestamp.
pub fn commit_null(cache: CacheCommit<'_>, plan: &CacheUpdatePlan) -> std::io::Result<()> {
    if plan.code_root.is_some() {
        return Err(std::io::Error::other("code state requires a patch commit"));
    }
    let mut transaction = Transaction::open(cache);
    let mut fields_valid = false;
    if let Some(tx) = &mut transaction {
        fields_valid = write_repair_fields(plan, &mut |offset, bytes| tx.write(offset, bytes))
            && plan.rename.as_ref().is_none_or(|rename| {
                write_cache_rename_fields(&mut |offset, bytes| tx.write(offset, bytes), rename)
            })
            && ((plan.repairs.is_empty() && plan.rename.is_none()) || tx.reseal_notes());
    }

    if let Some(out) = cache.output_path() {
        touch_modified(out)?;
        if fields_valid && plan.output_restored {
            // clonefile restores the contents into a new inode. Times alone
            // would leave the cache naming the deleted output, rejecting the
            // next null or patch even though this restoration was proven.
            if let (Some(tx), Some(identity)) =
                (&mut transaction, patched_identity(cache, out, None))
            {
                // A failure leaves the old identity, which safely rejects
                // the cache on the next invocation.
                tx.write_header(&CacheHeader::output_identity_patch(identity));
            }
        } else if fields_valid
            && let (Some(tx), Ok(metadata)) = (&mut transaction, std::fs::metadata(out))
        {
            let mtime_ns = stat_id(&metadata).mtime_ns;
            let ctime_ns = bald_input_name::change_time_ns(&metadata);
            // The output times are the null-link commit marker. Leave their
            // old values intact when an earlier field failed so the next run
            // rejects this cache instead of accepting a partial update.
            tx.write_header(&CacheHeader::output_times_patch(mtime_ns, ctime_ns));
        }
    }
    if let Some(completion) = cache.fast_completion() {
        completion.mark_null();
    }
    Ok(())
}

/// Commit cache metadata after the caller successfully patched the output.
pub fn commit_patch(cache: CacheCommit<'_>, plan: &FastPatchPlan) {
    mark_fast_relink_committed(cache);
    let Some(out) = cache.output_path() else {
        return;
    };
    let Some(mut tx) = Transaction::open(cache) else {
        return;
    };
    // A root is published only while the cache is disowned.
    if plan.cache.code_root.is_some() && !tx.disown() {
        return;
    }
    // Keep the established small-batch writes; the paired crossover sweep
    // starts the mapped route at 64 patched files.
    if bald_performance_policy::fast_relink::PRODUCTION.mapped_commit(plan.output.files.len()) {
        tx.map();
    }
    let fields_valid =
        write_repair_fields(&plan.cache, &mut |offset, bytes| tx.write(offset, bytes))
            && write_patch_fields(&plan.output, &mut |offset, bytes| tx.write(offset, bytes))
            && plan.cache.rename.as_ref().is_none_or(|rename| {
                write_cache_rename_fields(&mut |offset, bytes| tx.write(offset, bytes), rename)
            })
            && tx.reseal_notes()
            && write_code_root(&plan.cache, &mut |offset, bytes| tx.write(offset, bytes));
    if !fields_valid {
        return;
    }
    settle_output_best_effort(cache);
    // The output identity is the final commit marker. A failed write
    // leaves the cache disowned or naming the old output: a safe miss.
    tx.seal(out, plan.output.build_id);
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
    let Some(mut tx) = Transaction::open(cache) else {
        return;
    };
    if plan.cache.code_root.is_some() && !tx.disown() {
        return;
    }
    // Match the established ELF batch policy while retaining the final
    // output-identity commit marker and notes checksum ordering below.
    if cfg!(target_os = "macos")
        && plan.cache.rename.is_none()
        && bald_performance_policy::fast_relink::PRODUCTION.mapped_commit(plan.files.len())
    {
        tx.map();
    }
    let mut write = |offset, bytes: &[u8]| tx.write(offset, bytes);
    let mut fields_valid = write_repair_fields(&plan.cache, &mut write);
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
        .is_none_or(|rename| write_cache_rename_fields(&mut write, rename));
    tx.unmap();
    if !fields_valid
        || !tx.reseal_notes()
        || !write_code_root(&plan.cache, &mut |offset, bytes| tx.write(offset, bytes))
    {
        return;
    }
    if let Some(digests) = output_digests(cache.read()) {
        digests.note_patched(out, dirty);
    }
    settle_output_best_effort(cache);
    tx.seal(out, None);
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

fn write_cache_rename_fields(
    write: &mut impl FnMut(usize, &[u8]) -> bool,
    plan: &CacheRenamePlan,
) -> bool {
    // Invalidate the only route which could interpret a partly-renamed
    // manifest. The strict hash still names the OLD command until every path
    // field is in place, and the relaxed hash is restored as the final marker.
    write_hash_header(write, CacheHeader::rename_args_hash_patch(0))
        && plan
            .writes
            .iter()
            .all(|(offset, path)| write(*offset, path.as_bytes()))
        && plan
            .key_checks
            .iter()
            .all(|&(offset, check)| write(offset, &check.to_le_bytes()))
        && write_hash_header(write, CacheHeader::args_hash_patch(plan.args_hash))
        && write_hash_header(
            write,
            CacheHeader::rename_args_hash_patch(plan.rename_args_hash),
        )
}

fn write_hash_header(
    write: &mut impl FnMut(usize, &[u8]) -> bool,
    patch: CacheHeaderPatch<8>,
) -> bool {
    write(patch.offset(), patch.bytes())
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
        for (offset, key) in &patch_file.key_renames {
            valid &= write(*offset, key);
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

/// Abort here when a test asks (`bald_env::commit_crash`): everything but
/// the commit marker is written, the riskiest point for a crash.
pub(crate) fn crash_point() {
    if bald_env::commit_crash() {
        std::process::abort();
    }
}

/// Rewrite the notes check after note fields changed in `file`, a cache
/// opened for in-place updates; false leaves the cache to fail its check.
pub(crate) fn reseal_notes(file: &std::fs::File) -> bool {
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
    read(offset, len).is_some_and(|notes| {
        let patch = CacheHeader::notes_check_patch(&notes);
        write_exact_at(file, patch.bytes(), patch.offset())
    })
}

fn write_code_root(plan: &CacheUpdatePlan, write: &mut impl FnMut(usize, &[u8]) -> bool) -> bool {
    plan.code_root.is_none_or(|root| {
        let patch = CacheHeader::code_root_patch(root);
        write(patch.offset(), patch.bytes())
    })
}
