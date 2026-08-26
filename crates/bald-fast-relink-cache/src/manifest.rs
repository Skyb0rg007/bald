use bald_fast_relink_plan::CacheRenamePlan;
use bald_input_cache_state::{Loaded, rd_u64};

const NOTE_HEADER_LEN: usize = 32;

pub(crate) struct InputManifest {
    pub files: Vec<FileCheck>,
    pub misses: Vec<&'static str>,
    pub rename: Option<CacheRenamePlan>,
}

/// One decoded input-note record. All strings borrow the process-lifetime
/// cache mapping or the process-lifetime parsed argument storage.
pub(crate) struct FileCheck {
    pub cache_path: &'static str,
    pub path: &'static str,
    pub renamed: bool,
    pub size: u64,
    pub mtime_ns: u64,
    pub chash: u64,
    pub mtime_field_off: usize,
    pub path_field_off: usize,
}

pub(crate) fn decode(
    loaded: &Loaded,
    args_hash: u64,
    rename_args_hash: u64,
    prove_rename: bool,
    current_direct_inputs: &dyn Fn() -> Vec<&'static str>,
) -> Option<InputManifest> {
    let notes = loaded.notes;
    if notes.len() < 16 {
        fast_debug!("notes too short");
        return None;
    }
    let read_u32 =
        |offset: usize| u32::from_le_bytes(notes[offset..offset + 4].try_into().unwrap()) as usize;
    let file_count = read_u32(0);
    let miss_count = read_u32(4);
    let direct_count = read_u32(8);
    let mut position = 16;

    // Decode both lists before the filesystem sweep. `mtime_field_off` is the
    // absolute cache-file position used by a later accepted repair plan.
    let mut files = Vec::with_capacity(file_count);
    for _ in 0..file_count {
        if position + NOTE_HEADER_LEN > notes.len() {
            fast_debug!("note header out of bounds at {position}");
            return None;
        }
        let path_len = read_u32(position);
        let size = rd_u64(notes, position + 8);
        let mtime_ns = rd_u64(notes, position + 16);
        let chash = rd_u64(notes, position + 24);
        let mtime_field_off = loaded.notes_off + position + 16;
        position += NOTE_HEADER_LEN;
        if position + path_len > notes.len() {
            fast_debug!("note path out of bounds at {position} len {path_len}");
            return None;
        }
        let Ok(path) = std::str::from_utf8(&notes[position..position + path_len]) else {
            fast_debug!("note path not utf8 at {position}");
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
            fast_debug!("miss header out of bounds");
            return None;
        }
        let path_len = read_u32(position);
        position += 8;
        if position + path_len > notes.len() {
            fast_debug!("miss path out of bounds");
            return None;
        }
        let Ok(path) = std::str::from_utf8(&notes[position..position + path_len]) else {
            fast_debug!("miss path not utf8");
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

fn decode_rename(
    loaded: &Loaded,
    files: &mut [FileCheck],
    mut position: usize,
    direct_count: usize,
    args_hash: u64,
    rename_args_hash: u64,
    current_direct_inputs: &dyn Fn() -> Vec<&'static str>,
) -> Option<CacheRenamePlan> {
    // A relaxed command match is only an invitation to prove a positional
    // rename. Same-length paths let the validated cache be retargeted in
    // place; any count, length, or mapping ambiguity rejects the fast path.
    let notes = loaded.notes;
    let mut old_direct = Vec::with_capacity(direct_count);
    for _ in 0..direct_count {
        if position + 8 > notes.len() {
            fast_debug!("direct-input header out of bounds");
            return None;
        }
        let path_len =
            u32::from_le_bytes(notes[position..position + 4].try_into().unwrap()) as usize;
        position += 8;
        if position + path_len > notes.len() {
            fast_debug!("direct-input path out of bounds");
            return None;
        }
        let Ok(path) = std::str::from_utf8(&notes[position..position + path_len]) else {
            fast_debug!("direct-input path not utf8");
            return None;
        };
        old_direct.push((path, loaded.notes_off + position));
        position = (position + path_len).next_multiple_of(8);
    }
    if position != notes.len() {
        fast_debug!("notes have trailing bytes");
        return None;
    }

    let current = current_direct_inputs();
    if old_direct.len() != current.len() {
        fast_debug!("direct-input count changed");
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
            fast_debug!("ambiguous or differently-sized positional rename");
            return None;
        }
        forward.insert(old, new);
        reverse.insert(new, old);
        if *old != new {
            writes.push((*field_offset, new.to_owned()));
        }
    }
    if writes.is_empty() {
        fast_debug!("relaxed hash matched without a positional rename");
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
                fast_debug!("cache-entry path length changed");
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
