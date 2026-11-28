//! Where a full `--incremental` link left room that the loader protects,
//! kept beside the cache for the re-placing patch.
//!
//! The loader makes one range of an image read-only once it has relocated
//! it: the tables of addresses a program never writes (`.data.rel.ro`, the
//! global offset table). A patch segment is outside it, so what a patch put
//! there of such data stayed writable for the life of the process, as a
//! full link's never is. The link leaves zeros at the end of its global
//! offset table instead, inside the range, and notes where: nothing in the
//! image tells them from the table's own slots.
//!
//! The link also leaves room after its unwind records and after their
//! search table, unnamed address space and a hole in the file, so that a
//! first patch appends to them where they are: it moved both, most of a
//! million records of a large image, to have room at all.

use bald_binary_read::endian::{ByteOrder, Le};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"BALDROOM";
/// The record with the checksum it ends in: a patch writes where the
/// record says, so one damaged on disk is read as none.
const LEN: usize = 77;

/// The room a full link left.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Room {
    /// The start and size of the room the loader protects, at the end of
    /// the global offset table.
    pub protected: Option<(u64, u64)>,
    /// How many bytes `.eh_frame` and `.eh_frame_hdr` may each come to
    /// where they are.
    pub unwind: Option<(u64, u64)>,
    /// How many bytes `.rela.dyn` may come to where it is.
    pub relocations: Option<u64>,
    /// How many bytes `.relr.dyn` may.
    pub packed: Option<u64>,
}

fn path(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".elf-room")
}

/// Leave beside `cache` the `room` the link that records `generation`
/// left; no record, where it left none.
pub fn write(cache: &Path, generation: [u8; 16], room: Room) {
    let path = path(cache);
    if room == Room::default() {
        let _ = std::fs::remove_file(&path);
        return;
    }
    let mut record = MAGIC.to_vec();
    record.extend_from_slice(&generation);
    // A table with room has some size: no capacity is none.
    let tables = (room.relocations.unwrap_or(0), room.packed.unwrap_or(0));
    let pairs = [room.protected, room.unwind, Some(tables).filter(|&tables| tables != (0, 0))];
    record.push(u8::from(pairs[0].is_some()) | u8::from(pairs[1].is_some()) << 1 | u8::from(pairs[2].is_some()) << 2);
    for (first, second) in pairs.map(Option::unwrap_or_default) {
        record.extend_from_slice(&first.to_le_bytes());
        record.extend_from_slice(&second.to_le_bytes());
    }
    record.extend_from_slice(&bald_input_cache_check::blob_check(&record).to_le_bytes());
    let temporary = bald_input_cache_io::side_file(&path, ".tmp");
    if std::fs::write(&temporary, record).and_then(|()| std::fs::rename(&temporary, &path)).is_err() {
        let _ = std::fs::remove_file(&path);
    }
}

/// The room the full link whose cache has `generation` left.
pub fn read(cache: &Path, generation: &[u8; 16]) -> Room {
    let read = || {
        let record = std::fs::read(path(cache)).ok().filter(|record| record.len() == LEN)?;
        let (record, check) = record.split_at(LEN - 4);
        (bald_input_cache_check::blob_check(record).to_le_bytes() == *check).then_some(())?;
        let word = |at: usize| Le::read::<u64>(record, at);
        (record[..8] == *MAGIC && record[8..24] == *generation).then_some(())?;
        let pair = |bit: u8, at: usize| Some((record[24] & bit != 0).then_some((word(at)?, word(at + 8)?)));
        let (relocations, packed) = pair(4, 57)?.unwrap_or_default();
        let some = |capacity: u64| Some(capacity).filter(|&capacity| capacity != 0);
        Some(Room {
            protected: pair(1, 25)?,
            unwind: pair(2, 41)?,
            relocations: some(relocations),
            packed: some(packed),
        })
    };
    read().unwrap_or_default()
}

#[test]
fn the_room_is_read_by_the_link_that_left_it() {
    let directory = tempfile::tempdir().unwrap();
    let cache = directory.path().join("out.bald-cache");
    assert_eq!(read(&cache, &[1; 16]), Room::default());
    for room in [
        Room { protected: Some((0x4000, 0x800)), ..Room::default() },
        Room { unwind: Some((0x9000, 0x300)), ..Room::default() },
        Room { protected: Some((0x4000, 0)), unwind: Some((0x9000, 0x300)), relocations: Some(0x180), packed: None },
        Room { packed: Some(0x40), ..Room::default() },
        Room { relocations: Some(0x180), packed: Some(0x40), ..Room::default() },
    ] {
        write(&cache, [1; 16], room);
        assert_eq!(read(&cache, &[1; 16]), room);
        assert_eq!(read(&cache, &[2; 16]), Room::default());
    }
    // A record damaged on disk is no record.
    let room = Room { protected: Some((0x4000, 0x800)), unwind: Some((0x9000, 0x300)), ..Room::default() };
    write(&cache, [1; 16], room);
    let whole = std::fs::read(path(&cache)).unwrap();
    for at in 0..whole.len() {
        let mut damaged = whole.clone();
        damaged[at] ^= 4;
        std::fs::write(path(&cache), &damaged).unwrap();
        assert_eq!(read(&cache, &[1; 16]), Room::default(), "byte {at}");
    }
    std::fs::write(path(&cache), &whole).unwrap();
    assert_eq!(read(&cache, &[1; 16]), room);
    write(&cache, [1; 16], Room::default());
    assert_eq!(read(&cache, &[1; 16]), Room::default());
}
