use bald_fast_relink_plan::CacheRenamePlan;
use bald_input_cache_bytes::{read_u32, read_u64};
use bald_input_cache_format::Loaded;

const NOTE_HEADER_LEN: usize = 32;

pub(crate) struct InputManifest<'link> {
    pub files: Vec<FileCheck<'link>>,
    pub misses: Vec<&'link str>,
    pub rename: Option<CacheRenamePlan>,
}

/// One decoded input-note record. All strings borrow the process-lifetime
/// cache mapping or the process-lifetime parsed argument storage.
pub(crate) struct FileCheck<'link> {
    pub cache_path: &'link str,
    pub path: &'link str,
    pub renamed: bool,
    pub size: u64,
    pub mtime_ns: u64,
    pub chash: u64,
    pub mtime_field_off: usize,
    pub path_field_off: usize,
}

pub(crate) fn decode<'arg: 'link, 'link>(
    loaded: &Loaded<'link>,
    args_hash: u64,
    rename_args_hash: u64,
    prove_rename: bool,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
) -> Option<InputManifest<'link>> {
    let notes = loaded.notes;
    if notes.len() < 16 {
        return None;
    }
    let file_count = read_u32(notes, 0) as usize;
    let miss_count = read_u32(notes, 4) as usize;
    let direct_count = read_u32(notes, 8) as usize;
    let mut position = 16;

    // Decode both lists before the filesystem sweep. `mtime_field_off` is the
    // absolute cache-file position used by a later accepted repair plan.
    let mut files = Vec::with_capacity(file_count);
    for _ in 0..file_count {
        if position + NOTE_HEADER_LEN > notes.len() {
            return None;
        }
        let path_len = read_u32(notes, position) as usize;
        let size = read_u64(notes, position + 8);
        let mtime_ns = read_u64(notes, position + 16);
        let chash = read_u64(notes, position + 24);
        let mtime_field_off = loaded.notes_off + position + 16;
        position += NOTE_HEADER_LEN;
        if position + path_len > notes.len() {
            return None;
        }
        let Ok(path) = std::str::from_utf8(&notes[position..position + path_len]) else {
            return None;
        };
        let path_field_off = loaded.notes_off + position;
        position = (position + path_len).next_multiple_of(8);
        files.push(FileCheck {
            cache_path: path,
            path,
            renamed: false,
            size,
            mtime_ns,
            chash,
            mtime_field_off,
            path_field_off,
        });
    }

    let mut misses = Vec::with_capacity(miss_count);
    for _ in 0..miss_count {
        if position + 8 > notes.len() {
            return None;
        }
        let path_len = read_u32(notes, position) as usize;
        position += 8;
        if position + path_len > notes.len() {
            return None;
        }
        let Ok(path) = std::str::from_utf8(&notes[position..position + path_len]) else {
            return None;
        };
        position = (position + path_len).next_multiple_of(8);
        misses.push(path);
    }

    let rename = prove_rename.then(|| {
        decode_rename(
            loaded,
            &mut files,
            position,
            direct_count,
            args_hash,
            rename_args_hash,
            current_direct_inputs,
        )
    });
    let rename = match rename {
        Some(Some(plan)) => Some(plan),
        Some(None) => return None,
        None => None,
    };
    Some(InputManifest {
        files,
        misses,
        rename,
    })
}

fn decode_rename<'arg: 'link, 'link>(
    loaded: &Loaded<'link>,
    files: &mut [FileCheck<'link>],
    mut position: usize,
    direct_count: usize,
    args_hash: u64,
    rename_args_hash: u64,
    current_direct_inputs: &dyn Fn() -> Vec<&'arg str>,
) -> Option<CacheRenamePlan> {
    // A relaxed command match is only an invitation to prove a positional
    // rename. Same-length paths let the validated cache be retargeted in
    // place; any count, length, or mapping ambiguity rejects the fast path.
    let notes = loaded.notes;
    let mut old_direct = Vec::with_capacity(direct_count);
    for _ in 0..direct_count {
        if position + 8 > notes.len() {
            return None;
        }
        let path_len =
            u32::from_le_bytes(notes[position..position + 4].try_into().unwrap()) as usize;
        position += 8;
        if position + path_len > notes.len() {
            return None;
        }
        let Ok(path) = std::str::from_utf8(&notes[position..position + path_len]) else {
            return None;
        };
        old_direct.push((path, loaded.notes_off + position));
        position = (position + path_len).next_multiple_of(8);
    }
    if position != notes.len() {
        return None;
    }

    let current = current_direct_inputs();
    if old_direct.len() != current.len() {
        return None;
    }
    let mut forward: rustc_hash::FxHashMap<&str, &str> = Default::default();
    let mut reverse: rustc_hash::FxHashMap<&str, &str> = Default::default();
    let mut writes = Vec::new();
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
        }
    }
    Some(CacheRenamePlan {
        writes,
        args_hash,
        rename_args_hash,
    })
}
