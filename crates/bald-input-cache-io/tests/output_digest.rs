//! The output digest that proves an output unchanged where coarse
//! timestamps cannot: a rewrite at the same size within their tick keeps
//! every time the cache recorded.

use bald_input_cache_format::{CacheOutputIdentity, OUTPUT_DIGEST_LEN};
use bald_input_cache_io::output_digest::{OutputDigests, confirm, matches, seal, take};
use bald_input_name::MetadataIdentity;
use std::path::{Path, PathBuf};

fn scratch(name: &str, bytes: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "bald-output-digest-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, bytes).unwrap();
    path
}

/// The identity a stat of `path` gives, with every time at `time_ns`.
fn identity_at(path: &Path, time_ns: u64) -> CacheOutputIdentity {
    let size = std::fs::metadata(path).unwrap().len();
    let identity = MetadataIdentity {
        size,
        mtime_ns: time_ns,
        inode: 1,
        device: 2,
    };
    CacheOutputIdentity::new(identity, time_ns)
}

/// Whole seconds: HFS+, ext4 with 128-byte inodes, many FUSE mounts.
const COARSE: u64 = 1_700_000_001_000_000_000;
/// A nanosecond clock's time.
const FINE: u64 = 1_700_000_001_123_456_789;

fn rewrite_last_byte(path: &Path) {
    let mut bytes = std::fs::read(path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn only_coarse_times_need_a_digest() {
    let path = scratch("tick", b"output");
    assert!(identity_at(&path, COARSE).coarse());
    assert!(identity_at(&path, 1_700_000_002_000_000_000).coarse());
    // exFAT's ten milliseconds.
    assert!(identity_at(&path, 1_700_000_001_120_000_000).coarse());
    assert!(!identity_at(&path, FINE).coarse());
    // Fine times are sealed with no digest, read nothing, and pass.
    let fine = seal(identity_at(&path, FINE), &path, None, None);
    assert_eq!(fine.digest(), None);
    std::fs::remove_file(&path).unwrap();
    assert!(matches(fine, &path, None), "a fine record costs no read");
}

#[test]
fn a_coarse_record_proves_only_the_bytes_it_digested() {
    let path = scratch("coarse", &vec![7u8; (1 << 20) + 333]);
    let recorded = seal(identity_at(&path, COARSE), &path, None, None);
    assert!(recorded.digest().is_some());
    assert!(matches(recorded, &path, None));
    // Rewritten at the same size within the tick: the times would match.
    rewrite_last_byte(&path);
    assert!(!matches(recorded, &path, None));
    // No digest (an older cache, a failed read) proves nothing.
    assert!(!matches(identity_at(&path, COARSE), &path, None));
    // Nor does a missing output.
    let resealed = seal(identity_at(&path, COARSE), &path, None, None);
    assert!(matches(resealed, &path, None));
    std::fs::remove_file(&path).unwrap();
    assert!(!matches(resealed, &path, None));
}

#[test]
fn a_content_hash_build_id_is_the_digest() {
    // An output whose build ID at `at` is the digest of the rest, as a full
    // link and a patch write it.
    let at = 4096;
    let (bytes, id) = build_id_image(at, 251);
    let path = scratch("build-id", &bytes);
    let recorded = seal(identity_at(&path, COARSE), &path, Some(at as u64), None);
    let digest = recorded.digest().unwrap();
    assert_eq!(
        (digest.build_id_at(), digest.bytes()),
        (Some(at as u64), id)
    );
    assert!(matches(recorded, &path, None));
    // An edit elsewhere leaves the ID as it was, and no longer its digest.
    rewrite_last_byte(&path);
    assert!(!matches(recorded, &path, None));
    // A build ID past the end is no digest at all.
    let past = seal(
        identity_at(&path, COARSE),
        &path,
        Some(bytes.len() as u64),
        None,
    );
    assert_eq!(past.digest(), None);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn editing_only_the_build_id_invalidates_output_reuse() {
    for at in [4096, bald_output_digest::DIGEST_CHUNK - 7] {
        let (bytes, _) = build_id_image(at, 251);
        let path = scratch("edited-build-id", &bytes);
        let recorded = seal(identity_at(&path, COARSE), &path, Some(at as u64), None);
        let released = take(&path, Some(at as u64), None);
        assert!(matches(recorded, &path, None));
        for offset in [0, OUTPUT_DIGEST_LEN - 1] {
            let mut edited = bytes.clone();
            edited[at + offset] ^= 1;
            std::fs::write(&path, edited).unwrap();
            assert!(!matches(recorded, &path, None));
            for time in [FINE, COARSE] {
                assert_eq!(
                    confirm(identity_at(&path, time), &path, released),
                    identity_at(&path, time).disowned()
                );
            }
        }
        std::fs::remove_file(path).unwrap();
    }
}

/// An output whose identity settles only after the build was released: the
/// digest taken at release decides what teardown records.
#[test]
fn teardown_records_a_released_output_only_if_it_still_holds() {
    let path = scratch("released", &vec![5u8; (1 << 20) + 77]);
    let released = take(&path, None, None);
    assert!(released.is_some());
    // Untouched: fine times record no digest; coarse ones the released one,
    // with no second pass needed to prove the next link.
    let fine = confirm(identity_at(&path, FINE), &path, released);
    assert_eq!(fine, identity_at(&path, FINE));
    let coarse = confirm(identity_at(&path, COARSE), &path, released);
    assert_eq!(coarse.digest(), released);
    assert!(matches(coarse, &path, None));
    // Rewritten after release: whatever the times, an identity no output has.
    rewrite_last_byte(&path);
    for time in [FINE, COARSE] {
        let disowned = confirm(identity_at(&path, time), &path, released);
        assert_eq!(disowned, identity_at(&path, time).disowned());
        assert_eq!(disowned.identity().size, u64::MAX);
        assert_eq!(disowned.digest(), None);
    }
    // No digest taken at release proves nothing either.
    let untaken = confirm(identity_at(&path, FINE), &path, None);
    assert_eq!(untaken.identity().size, u64::MAX);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn a_released_build_id_is_checked_against_the_whole_output() {
    let at = 4096;
    let (bytes, id) = build_id_image(at, 241);
    let path = scratch("released-build-id", &bytes);
    // Twenty bytes read at release.
    let released = take(&path, Some(at as u64), None);
    assert_eq!(
        released.map(|digest| (digest.build_id_at(), digest.bytes())),
        Some((Some(at as u64), id))
    );
    let coarse = confirm(identity_at(&path, COARSE), &path, released);
    assert_eq!(coarse.digest(), released);
    // An edit that leaves the build ID alone still disowns the output.
    rewrite_last_byte(&path);
    let edited = confirm(identity_at(&path, FINE), &path, released);
    assert_eq!(edited.identity().size, u64::MAX);
    std::fs::remove_file(&path).unwrap();
}

/// A digest noted from the bytes a link wrote is the one a read-back of the
/// file gives, and recording it reads nothing: here the file is replaced
/// behind the note's back, and the note still wins.
#[test]
fn a_written_digest_is_recorded_without_reading_the_output() {
    let bytes: Vec<u8> = (0..(3 << 20) + 5).map(|i| (i % 253) as u8).collect();
    let path = scratch("written", &bytes);
    let digests = OutputDigests::default();
    let parts = [
        &bytes[..100],
        &bytes[100..(2 << 20) + 1],
        &bytes[(2 << 20) + 1..],
    ];
    digests.record_written(bytes.len() as u64, bald_output_digest::digest_parts(&parts));
    let read_back = seal(identity_at(&path, COARSE), &path, None, None);
    let noted = seal(identity_at(&path, COARSE), &path, None, Some(&digests));
    assert_eq!(noted, read_back);
    assert!(matches(noted, &path, None));
    assert_eq!(take(&path, None, Some(&digests)), take(&path, None, None));
    // Same size, other bytes: only a read would see them.
    rewrite_last_byte(&path);
    let unread = seal(identity_at(&path, COARSE), &path, None, Some(&digests));
    assert_eq!(unread, read_back);
    assert_eq!(take(&path, None, Some(&digests)), read_back.digest());
    assert!(!matches(unread, &path, None));
    // A note for another size is not this output's: the file is hashed.
    let other = OutputDigests::default();
    other.record_written(bytes.len() as u64 + 1, [9; OUTPUT_DIGEST_LEN]);
    let hashed = seal(identity_at(&path, COARSE), &path, None, Some(&other));
    assert!(matches(hashed, &path, None));
    // A 20-byte build ID still stands for the output, and fine times record
    // nothing.
    let id = seal(identity_at(&path, COARSE), &path, Some(64), Some(&digests));
    assert_eq!(id.digest().unwrap().build_id_at(), Some(64));
    let fine = seal(identity_at(&path, FINE), &path, None, Some(&digests));
    assert_eq!(fine.digest(), None);
    std::fs::remove_file(&path).unwrap();
}

/// A patch's digest comes from the chunks the proof hashed, with only the
/// patched ones read again, and equals a read-back of the patched file.
#[test]
fn a_patched_digest_rereads_only_the_patched_chunks() {
    let chunk = bald_output_digest::DIGEST_CHUNK;
    let mut bytes: Vec<u8> = (0..4 * chunk + 9).map(|i| (i % 249) as u8).collect();
    let path = scratch("patched", &bytes);
    let read_back = |path: &Path| seal(identity_at(path, COARSE), path, None, None);
    let digests = OutputDigests::default();
    assert!(matches(read_back(&path), &path, Some(&digests)));
    let patch = |bytes: &mut Vec<u8>, at: usize, len: usize| {
        bytes[at..at + len].iter_mut().for_each(|b| *b ^= 0x5a);
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        bald_input_cache_io::write_all_at(&file, &bytes[at..at + len], at as u64).unwrap();
    };
    patch(&mut bytes, chunk + 10, 30);
    patch(&mut bytes, 3 * chunk - 2, 4);
    digests.note_patched(
        &path,
        &[chunk + 10..chunk + 40, 3 * chunk - 2..3 * chunk + 2],
    );
    let noted = seal(identity_at(&path, COARSE), &path, None, Some(&digests));
    assert_eq!(noted, read_back(&path));
    assert!(matches(noted, &path, None));

    // An edit the patch did not report is not read: the digest misses it,
    // and the next proof fails safe, to a full link.
    let digests = OutputDigests::default();
    assert!(matches(noted, &path, Some(&digests)));
    patch(&mut bytes, 10, 1);
    patch(&mut bytes, 2 * chunk, 1);
    digests.note_patched(
        &path,
        &[2 * chunk..2 * chunk + 1, 2 * chunk + 5..2 * chunk + 6],
    );
    let stale = seal(identity_at(&path, COARSE), &path, None, Some(&digests));
    assert_ne!(stale, read_back(&path));
    assert!(!matches(stale, &path, None));

    // A patch that resizes the output rehashes from where the sizes part.
    let digests = OutputDigests::default();
    assert!(matches(read_back(&path), &path, Some(&digests)));
    bytes.truncate(2 * chunk + 7);
    std::fs::write(&path, &bytes).unwrap();
    digests.note_patched(&path, &[]);
    let resized = seal(identity_at(&path, COARSE), &path, None, Some(&digests));
    assert_eq!(resized, read_back(&path));

    // Without a proof's chunks (fine times) a patch notes nothing.
    let unproved = OutputDigests::default();
    unproved.note_patched(&path, &[0..1, 5..6]);
    let hashed = seal(identity_at(&path, COARSE), &path, None, Some(&unproved));
    assert_eq!(hashed, read_back(&path));
    std::fs::remove_file(&path).unwrap();
}

/// `matches` reads the output through its descriptor; its answer is the one
/// the digest of the whole file in memory (as a mapping gives it) gives,
/// with and without a build ID, across chunk boundaries and edits.
#[test]
fn reading_the_output_proves_what_mapping_it_did() {
    let chunk = bald_output_digest::DIGEST_CHUNK;
    for len in [0, 1, chunk - 1, chunk, 3 * chunk + 17] {
        let mut bytes: Vec<u8> = (0..len).map(|i| (i % 247) as u8).collect();
        let at = len.saturating_sub(OUTPUT_DIGEST_LEN) / 2;
        let build_id = (len >= OUTPUT_DIGEST_LEN).then_some(at);
        if let Some(at) = build_id {
            bytes[at..at + OUTPUT_DIGEST_LEN].fill(0);
            let id = bald_output_digest::build_id_digest(&bytes);
            bytes[at..at + OUTPUT_DIGEST_LEN].copy_from_slice(&id);
        }
        let path = scratch(&format!("read-{len}"), &bytes);
        for build_id_at in [None, build_id.map(|at| at as u64)] {
            let recorded = seal(identity_at(&path, COARSE), &path, build_id_at, None);
            let mapped = |path: &Path| {
                let digest = recorded.digest().unwrap();
                let zeroed = digest
                    .build_id_at()
                    .map_or(0..0, |at| at as usize..at as usize + OUTPUT_DIGEST_LEN);
                let bytes = std::fs::read(path).unwrap();
                bytes.len() as u64 == recorded.identity().size
                    && bald_output_digest::digest_zeroing(&bytes, zeroed) == digest.bytes()
            };
            assert!(mapped(&path));
            assert_eq!(matches(recorded, &path, None), mapped(&path));
            if len > 0 {
                let mut edited = bytes.clone();
                edited[len - 1] ^= 1;
                std::fs::write(&path, &edited).unwrap();
                assert_eq!(matches(recorded, &path, None), mapped(&path));
                std::fs::write(&path, &bytes).unwrap();
            }
        }
        std::fs::remove_file(&path).unwrap();
    }
}

fn build_id_image(at: usize, modulus: usize) -> (Vec<u8>, [u8; OUTPUT_DIGEST_LEN]) {
    let mut bytes: Vec<u8> = (0..(3 * 4096).max(at + OUTPUT_DIGEST_LEN + 100))
        .map(|i| (i % modulus) as u8)
        .collect();
    bytes[at..at + OUTPUT_DIGEST_LEN].fill(0);
    let id = bald_output_digest::build_id_digest(&bytes);
    bytes[at..at + OUTPUT_DIGEST_LEN].copy_from_slice(&id);
    (bytes, id)
}

#[test]
fn explicit_content_seals_use_written_bytes_even_on_fine_timestamp_hosts() {
    let path = scratch("required-fine", b"original output");
    let digests = OutputDigests::default();
    digests.require();
    digests.note_written(&path, &[b"original output"]);
    let record = seal(identity_at(&path, FINE), &path, None, Some(&digests));
    assert!(record.digest().is_some());
    // The content seal was taken from the produced bytes, not a later rewrite.
    rewrite_last_byte(&path);
    assert_eq!(
        record.digest(),
        seal(identity_at(&path, FINE), &path, None, Some(&digests)).digest()
    );
    std::fs::remove_file(path).unwrap();
}
