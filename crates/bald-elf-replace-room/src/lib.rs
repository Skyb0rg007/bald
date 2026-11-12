//! Where a full `--incremental` link left room that the loader protects,
//! kept beside the cache for the re-placing patch
//! (`docs/elf-incremental.md`).
//!
//! The loader makes one range of an image read-only once it has relocated
//! it: the tables of addresses a program never writes (`.data.rel.ro`, the
//! global offset table). A patch segment is outside it, so what a patch put
//! there of such data stayed writable for the life of the process, as a
//! full link's never is. The link leaves zeros at the end of its global
//! offset table instead, inside the range, and notes where: nothing in the
//! image tells them from the table's own slots.

use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"BALDROOM";

fn path(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".elf-room")
}

/// Leave beside `cache` where the link that records `generation` left
/// `size` bytes of room at address `start`; none, where it left none.
pub fn write(cache: &Path, generation: [u8; 16], room: Option<(u64, u64)>) {
    let path = path(cache);
    let Some((start, size)) = room else {
        let _ = std::fs::remove_file(&path);
        return;
    };
    let mut record = MAGIC.to_vec();
    record.extend_from_slice(&generation);
    record.extend_from_slice(&start.to_le_bytes());
    record.extend_from_slice(&size.to_le_bytes());
    let temporary = bald_input_cache_io::side_file(&path, ".tmp");
    if std::fs::write(&temporary, record).and_then(|()| std::fs::rename(&temporary, &path)).is_err() {
        let _ = std::fs::remove_file(&path);
    }
}

/// The room (start, size) the full link whose cache has `generation` left.
pub fn read(cache: &Path, generation: &[u8; 16]) -> Option<(u64, u64)> {
    let record = std::fs::read(path(cache)).ok().filter(|record| record.len() == 40)?;
    let word = |at: usize| Some(u64::from_le_bytes(record.get(at..at + 8)?.try_into().ok()?));
    (record[..8] == *MAGIC && record[8..24] == *generation).then_some(())?;
    Some((word(24)?, word(32)?))
}

#[test]
fn the_room_is_read_by_the_link_that_left_it() {
    let directory = tempfile::tempdir().unwrap();
    let cache = directory.path().join("out.bald-cache");
    assert_eq!(read(&cache, &[1; 16]), None);
    write(&cache, [1; 16], Some((0x4000, 0x800)));
    assert_eq!(read(&cache, &[1; 16]), Some((0x4000, 0x800)));
    assert_eq!(read(&cache, &[2; 16]), None);
    write(&cache, [1; 16], None);
    assert_eq!(read(&cache, &[1; 16]), None);
}
