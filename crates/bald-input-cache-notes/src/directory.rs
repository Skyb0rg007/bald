//! Directory dependencies have listing digests, never ordinary file bytes.
use bald_input_name::{NoteTime, note_time};
use std::ffi::OsString;
use std::hash::Hasher;
use std::path::Path;

/// No regular input can have this length. Older readers conservatively
/// reject the note; the wire record and ordinary file proof are unchanged.
pub const SIZE: u64 = u64::MAX;

pub struct Listing {
    pub names: Vec<OsString>,
    pub time: NoteTime,
    /// Zero means enumeration raced with a directory mutation.
    pub hash: u64,
}

/// The caller uses these exact names for expansion and records their digest.
/// A later proof enumerates again, so coarse or restored directory times do
/// not hide additions, removals or renames.
#[cold]
pub fn read(path: &Path) -> std::io::Result<Listing> {
    let before = std::fs::metadata(path)?;
    let mut names = std::fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    names.sort_unstable();
    let after = std::fs::metadata(path)?;
    let mut digest = rustc_hash::FxHasher::default();
    for name in &names {
        let bytes = name.as_encoded_bytes();
        digest.write(&(bytes.len() as u64).to_le_bytes());
        digest.write(bytes);
    }
    let time = note_time(&after);
    let hash = if before.is_dir()
        && after.is_dir()
        && note_time(&before) == time
        && before.len() == after.len()
    {
        digest.finish().max(1)
    } else {
        0
    };
    Ok(Listing { names, time, hash })
}
