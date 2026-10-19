use bald_fast_relink_plan::CacheRenamePlan;
use bald_input_cache_format::Loaded;
use bald_input_cache_notes::{CacheNotesCursor, DecodedCacheNotes};
use bald_input_name::NoteTime;
use std::borrow::Cow;
use std::path::Path;

pub(crate) struct InputManifest<'link> {
    pub files: Vec<FileCheck<'link>>,
    pub misses: Vec<Cow<'link, str>>,
    /// The warnings the cached link gave that a relink repeats, in order.
    pub warnings: Vec<&'link str>,
    pub rename: Option<CacheRenamePlan>,
}

/// One decoded input-note record. All strings borrow the process-lifetime
/// cache mapping or the process-lifetime parsed argument storage.
pub(crate) struct FileCheck<'link> {
    pub cache_path: &'link str,
    pub path: &'link str,
    pub disk_path: Cow<'link, str>,
    pub renamed: bool,
    pub size: u64,
    pub mtime_ns: u64,
    pub stamp: u32,
    pub chash: u64,
    pub size_field_off: usize,
    pub mtime_field_off: usize,
    pub chash_field_off: usize,
    pub path_field_off: usize,
}

impl FileCheck<'_> {
    pub fn time(&self) -> NoteTime {
        NoteTime {
            mtime_ns: self.mtime_ns,
            stamp: self.stamp,
        }
    }
}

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
    for _ in 0..counts.misses {
        let path = cursor.next_path()?.path;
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
    Some(InputManifest {
        files,
        misses,
        warnings,
        rename,
    })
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
    let mut forward: rustc_hash::FxHashMap<&str, &str> = Default::default();
    let mut reverse: rustc_hash::FxHashMap<&str, &str> = Default::default();
    let mut writes = Vec::new();
    let mut renamed = Vec::new();
    let mut key_checks = Vec::new();
    for ((old, field_offset), &new) in old_direct.iter().zip(&current) {
        if old.len() != new.len()
            || forward.get(old).is_some_and(|&seen| seen != new)
            || reverse.get(new).is_some_and(|&seen| seen != *old)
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
            key_checks.push(loaded.renamed_key_check(
                entry,
                check.cache_path.as_bytes(),
                new.as_bytes(),
            )?);
        }
    }
    Some(CacheRenamePlan {
        key_checks,
        writes,
        renamed,
        args_hash,
        rename_args_hash,
    })
}

fn disk_path<'a>(root: Option<&Path>, path: &'a str) -> Cow<'a, str> {
    match bald_chroot::resolve(root, Path::new(path)) {
        Cow::Borrowed(_) => Cow::Borrowed(path),
        Cow::Owned(path) => Cow::Owned(path.to_string_lossy().into_owned()),
    }
}
