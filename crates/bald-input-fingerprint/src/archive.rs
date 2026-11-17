//! An archive's hash, made of its members' hashes.
//!
//! A build rewrites archives whose members did not change (cargo, every
//! library that depends on the one edited), and a relink read each twice:
//! whole, to tell whether the file changed, and member by member, to tell
//! which did. Gigabytes, twice, on every relink of a Rust program. The
//! hash of an archive is that of its members' hashes and of every byte
//! between them, and the members' are kept for who asks next.
//!
//! The members are hashed on several cores, where one took 12 ms for each
//! of a program's 40 MiB libraries: half of what a small patch takes.

use crate::probe_hash;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// The least archive hashed so: a smaller one's hash is its bytes'.
pub const LEAST: usize = 4 << 20;

/// A member's offset in its archive, its size and its [`probe_hash`].
pub type Member = (usize, usize, u64);

type Noted = ((usize, usize), u64, Arc<[Member]>);

/// The archives hashed, by where their bytes were: few, each wide.
static NOTED: Mutex<Vec<Noted>> = Mutex::new(Vec::new());

/// Where each member's bytes are, whatever the member is: every byte of
/// the archive is in one, or between two.
fn extents(bytes: &[u8]) -> Option<Vec<(usize, usize)>> {
    let (mut at, mut found) = (8, Vec::new());
    while at < bytes.len() {
        let header = bytes.get(at..at + 60)?;
        if header[58..] != *b"`\n" {
            return None;
        }
        let size: usize = std::str::from_utf8(&header[48..58]).ok()?.trim_end().parse().ok()?;
        let end = (at + 60).checked_add(size).filter(|&end| end <= bytes.len())?;
        found.push((at + 60, size));
        at = end + (end & 1);
    }
    Some(found)
}

/// The hash of an archive's `bytes`, of which the caller takes both lanes;
/// none for bytes that are not members one after another.
pub(crate) fn hash(bytes: &[u8]) -> Option<u128> {
    let extents = extents(bytes)?;
    let mut hashes = vec![0u64; extents.len()];
    let member = |&(start, size): &(usize, usize)| probe_hash(&bytes[start..start + size]);
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    // A thread for each 40 MiB of a very large archive, past the 16 of any
    // other: 45 for DuckDB's 1.8 GiB library, whose hash was 53 ms of a
    // 130 ms patch on 16 and is 46 so, the patch 20 ms sooner.
    let most = (bytes.len() / (40 << 20)).max(16);
    let threads = cores.min(most).min(extents.len()).min(bytes.len() / LEAST);
    if threads < 2 {
        hashes.iter_mut().zip(&extents).for_each(|(hash, extent)| *hash = member(extent));
    } else {
        // Each thread takes the next member: one may be most of the archive.
        let next = AtomicUsize::new(0);
        let made: Vec<Vec<(usize, u64)>> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        let mut made = Vec::new();
                        loop {
                            let k = next.fetch_add(1, Ordering::Relaxed);
                            let Some(extent) = extents.get(k) else { break };
                            made.push((k, member(extent)));
                        }
                        made
                    })
                })
                .collect();
            workers.into_iter().map(|worker| worker.join().unwrap_or_default()).collect()
        });
        made.into_iter().flatten().for_each(|(k, hash)| hashes[k] = hash);
    }
    let mut whole = twox_hash::XxHash3_128::new();
    whole.write(b"members");
    whole.write(&(bytes.len() as u64).to_le_bytes());
    let mut at = 0;
    for (&(start, size), hash) in extents.iter().zip(&hashes) {
        whole.write(&bytes[at..start]);
        whole.write(&hash.to_le_bytes());
        at = start + size;
    }
    whole.write(&bytes[at..]);
    let whole = whole.finish_128();
    let members = extents.iter().zip(&hashes).map(|(&(start, size), &hash)| (start, size, hash)).collect();
    note(bytes, crate::fold_hash(whole), members);
    Some(whole)
}

/// Remember proved members for this exact view; no input bytes are read.
pub fn note(bytes: &[u8], hash: u64, members: Arc<[Member]>) {
    let key = (bytes.as_ptr() as usize, bytes.len());
    let mut noted = NOTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    noted.retain(|(at, ..)| *at != key);
    noted.push((key, hash, members));
}

/// The members of the archive `bytes`, which [`probe_hash`] gave `hash`,
/// if it hashed them where they are. Other bytes that were there once
/// hashed to something else: a hash that is theirs is of these members.
pub fn members(bytes: &[u8], hash: u64) -> Option<Arc<[Member]>> {
    let key = (bytes.as_ptr() as usize, bytes.len());
    let noted = NOTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    noted.iter().find(|(at, of, _)| *at == key && *of == hash).map(|(.., members)| Arc::clone(members))
}

#[test]
fn an_archive_is_told_from_one_that_differs_anywhere() {
    let member = |name: &str, size: usize, fill: u8| {
        let mut bytes = format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644).into_bytes();
        bytes.extend(std::iter::repeat_n(fill, size));
        bytes.extend(std::iter::repeat_n(b'\n', size & 1));
        bytes
    };
    let mut bytes = b"!<arch>\n".to_vec();
    bytes.extend(member("/", 4097, 1));
    bytes.extend(member("small.o/", 300, 2));
    bytes.extend(member("large.o/", crate::WIDE + 9, 3));
    bytes.extend(member("last.o/", 2 * crate::PIECE, 4));
    let hash = probe_hash(&bytes);
    let noted = members(&bytes, hash).unwrap();
    assert_eq!(noted.len(), 4);
    for &(start, size, of) in noted.iter() {
        assert_eq!(of, probe_hash(&bytes[start..start + size]));
    }
    assert!(members(&bytes, hash ^ 1).is_none());
    assert_eq!(hash, probe_hash(&bytes.clone()));
    // A header's byte, a member's, the padding after one, the last.
    let padding = 8 + 60 + 4097;
    for at in [3, 20, 8 + 60, padding, padding + 61 + 300 + 60 + crate::WIDE, bytes.len() - 1] {
        bytes[at] ^= 0x40;
        assert_ne!(probe_hash(&bytes), hash, "{at}");
        bytes[at] ^= 0x40;
    }
    assert_ne!(probe_hash(&bytes[..bytes.len() - 1]), hash);
    // Bytes that are no archive's hash as any wide input's do.
    bytes[8 + 58] = b'?';
    assert_ne!(probe_hash(&bytes), hash);
    assert!(members(&bytes, probe_hash(&bytes)).is_none());
}
