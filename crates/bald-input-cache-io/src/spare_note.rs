//! A large output's spare (`bald_output_spare::name`) is a second hard link
//! to it, which moves the output's ctime after the relink cache recorded it.
//! Where the output stays in place for its next link (nothing deletes it, as
//! rustc does), that read as a change outside the linker. The link notes the
//! move beside the spare, and the next proof accepts exactly that move.
use crate::side_file;
use bald_input_name::change_time_ns;
use std::fs::Metadata;
use std::path::{Path, PathBuf};

/// The note beside `spare`: inode, device, size, mtime, ctime before and
/// after the name, little-endian.
pub fn spare_note(spare: &Path) -> PathBuf {
    side_file(spare, ".ctime")
}

/// Note that naming `spare` moved only the output's ctime, `before` to `after`.
pub fn note_spare_name(spare: &Path, before: &Metadata, after: &Metadata) {
    let (was, now) = (crate::stat_id(before), crate::stat_id(after));
    if was != now || change_time_ns(before) == change_time_ns(after) {
        return;
    }
    let fields = [was.inode, was.device, was.size, was.mtime_ns, change_time_ns(before), change_time_ns(after)];
    let _ = std::fs::write(spare_note(spare), fields.map(u64::to_le_bytes).concat());
}

/// Whether the output at `metadata` is the one `recorded` (inode, device,
/// size, mtime, ctime) but for the ctime its spare beside `cache` moved.
pub fn moved_by_spare(cache: &Path, recorded: [u64; 5], metadata: &Metadata) -> bool {
    let Ok(bytes) = std::fs::read(spare_note(&side_file(cache, ".output.spare"))) else {
        return false;
    };
    let Ok(bytes) = <[u8; 48]>::try_from(bytes.as_slice()) else {
        return false;
    };
    let note: [u64; 6] = std::array::from_fn(|i| u64::from_le_bytes(bytes[i * 8..][..8].try_into().unwrap()));
    let now = crate::stat_id(metadata);
    note[..5] == recorded
        && [now.inode, now.device, now.size, now.mtime_ns] == recorded[..4]
        && note[5] == change_time_ns(metadata)
}
