use bald_fast_relink_plan::CacheRenamePlan;
use bald_fast_relink_plan::input::{FileCheck, InputManifest};
use bald_input_cache_format::Loaded;
use bald_input_cache_notes::{CacheNotesCursor, DecodedCacheNotes};
use std::borrow::Cow;
use std::path::Path;

pub(crate) fn decode<'arg: 'link, 'link>(
    loaded: &Loaded<'link>,
    root: Option<&Path>,
    args_hash: u64,
    rename_args_hash: u64,
    prove_rename: bool,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
) -> Option<InputManifest<'link>> {
    let decoded = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off)?;
    let mut cursor = decoded.cursor;
    let counts = decoded.counts;

    // Decode both lists before the filesystem sweep. `mtime_field_off` is the
    // absolute cache-file position used by a later accepted repair plan.
    let mut files = Vec::with_capacity(counts.notes);
    for _ in 0..counts.notes {
        let note = cursor.next_note()?;
        files.push(FileCheck {
            cache_path: note.path,
            path: note.path,
            disk_path: Cow::Borrowed(note.path),
            renamed: false,
            size: note.size,
            mtime_ns: note.mtime_ns,
            stamp: note.stamp,
            chash: note.content_hash,
            size_field_off: note.size_field_offset,
            mtime_field_off: note.mtime_field_offset,
            chash_field_off: note.content_hash_field_offset,
            path_field_off: note.path_field_offset,
        });
    }

    let mut misses = Vec::with_capacity(counts.misses);
    let mut warnings = Vec::new();
    let mut null_only = false;
    for _ in 0..counts.misses {
        let path = cursor.next_path()?.path;
        if bald_input_cache_notes::environment::is_probe(path) {
            continue;
        }
        if bald_input_cache_notes::null_only::is_reserved(path) {
            null_only |= bald_input_cache_notes::null_only::is_marker(path);
            continue;
        }
        match bald_input_cache_notes::replayed_warning(path) {
            Some(warning) => warnings.push(warning),
            None => misses.push(disk_path(root, path)),
        }
    }

    let rename = if prove_rename {
        Some(decode_rename(
            loaded,
            &mut files,
            &mut cursor,
            counts.direct_inputs,
            args_hash,
            rename_args_hash,
            current_direct_inputs,
        )?)
    } else {
        None
    };
    for file in &mut files {
        file.disk_path = disk_path(root, file.path);
    }
    Some(InputManifest { files, misses, warnings, rename, null_only })
}

fn decode_rename<'arg: 'link, 'link>(
    loaded: &Loaded<'link>,
    files: &mut [FileCheck<'link>],
    cursor: &mut CacheNotesCursor<'link>,
    direct_count: usize,
    args_hash: u64,
    rename_args_hash: u64,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
) -> Option<CacheRenamePlan> {
    // A relaxed command match is only an invitation to prove a positional
    // rename. Same-length paths let the validated cache be retargeted in
    // place; any count, length, or mapping ambiguity rejects the fast path.
    let mut old_direct = Vec::with_capacity(direct_count);
    for _ in 0..direct_count {
        let path = cursor.next_path()?;
        old_direct.push((path.path, path.field_offset));
    }
    if !cursor.is_finished() {
        return None;
    }

    let current = current_direct_inputs();
    if old_direct.len() != current.len() {
        return None;
    }
    // A path the old list has elsewhere moved rather than was renamed, as
    // rustc's rlibs do when a crate's uses of them change: pairing it by
    // position would give it another input's record. Inputs whose records
    // hash alike can trade places, which no link can observe.
    let was: rustc_hash::FxHashSet<&str> = old_direct.iter().map(|(path, _)| *path).collect();
    let records: rustc_hash::FxHashMap<&str, (u64, u64)> =
        files.iter().map(|check| (check.cache_path, (check.size, check.chash))).collect();
    let alike = |old: &str, new: &str| {
        records.get(old).is_some_and(|&(size, hash)| hash != 0 && records.get(new) == Some(&(size, hash)))
    };
    let mut forward: rustc_hash::FxHashMap<&str, &str> = Default::default();
    let mut reverse: rustc_hash::FxHashMap<&str, &str> = Default::default();
    let mut writes = Vec::new();
    let mut renamed = Vec::new();
    let mut key_checks = Vec::new();
    for ((old, field_offset), &new) in old_direct.iter().zip(&current) {
        if old.len() != new.len()
            || (*old != new && was.contains(new) && !alike(old, new))
            || forward.get(old).is_some_and(|&seen| seen != new)
            || reverse.get(new).is_some_and(|&seen| seen != *old)
        {
            return None;
        }
        // rustc renames every codegen unit's object each session, and may
        // swap one unit for another in the same build: the lists are then as
        // long as each other, but pairing them by position gives every unit
        // after the swap its neighbour's record. Those are not renames.
        if *old != new
            && let (Cow::Owned(old), Cow::Owned(new)) =
                (bald_input_name::stable_input_name(old), bald_input_name::stable_input_name(new))
            && old != new
        {
            return None;
        }
        forward.insert(old, new);
        reverse.insert(new, old);
        if *old != new {
            writes.push((*field_offset, new.to_owned()));
            renamed.push(((*old).to_owned(), new.to_owned()));
        }
    }
    if writes.is_empty() {
        return None;
    }

    for check in files {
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
                return None;
            }
            writes.push((entry.path_off, new.to_owned()));
            key_checks.push(loaded.renamed_key_check(entry, check.cache_path.as_bytes(), new.as_bytes())?);
        }
    }
    Some(CacheRenamePlan { key_checks, writes, renamed, args_hash, rename_args_hash })
}

fn disk_path<'a>(root: Option<&Path>, path: &'a str) -> Cow<'a, str> {
    match bald_chroot::resolve(root, &bald_input_file_name::path(path)) {
        Cow::Borrowed(_) => Cow::Borrowed(path),
        Cow::Owned(path) => Cow::Owned(bald_input_file_name::of_path(&path).into_owned()),
    }
}
