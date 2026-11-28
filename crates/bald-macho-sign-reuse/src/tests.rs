use super::{PAGE, decode};
#[cfg(unix)]
use super::{Reuse, current};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_macho_types::{CPU_TYPE_ARM64, LC_CODE_SIGNATURE, MH_EXECUTE, MH_MAGIC_64};
use std::io::Write;

fn predecessor() -> (tempfile::NamedTempFile, Vec<u8>) {
    let limit = 16 * PAGE + 31;
    let mut image = vec![37u8; limit];
    image[..32].fill(0);
    for (at, value) in [
        (0, MH_MAGIC_64),
        (4, CPU_TYPE_ARM64 as u32),
        (12, MH_EXECUTE),
        (16, 1),
        (20, 16),
        (32, LC_CODE_SIGNATURE),
        (36, 16),
        (40, limit as u32),
    ] {
        Le::put_at::<u32>(&mut image, at, value);
    }
    let count = limit.div_ceil(PAGE);
    let size = bald_macho_sign::signature_size("reuse-test", count).unwrap();
    Le::put_at(&mut image, 44, size as u32);
    let hashes = bald_macho_sign::page_hashes(&image);
    let signature =
        bald_macho_sign::build_with_hashes("reuse-test", image.len(), limit as u64, 0, PAGE as u64, true, &hashes)
            .unwrap();
    image.extend(signature);
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&image).unwrap();
    (file, image)
}
// Elsewhere a predecessor's mtime may move at writeback, so it is never reused.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unchanged_pages_and_partial_extents_match_full_signing() {
    let (file, image) = predecessor();
    let identity = current(file.as_file()).unwrap();
    let reuse = Reuse::from_file(file.reopen().unwrap(), identity).unwrap();
    let limit = 16 * PAGE + 31;
    for length in [limit - PAGE, limit, limit + PAGE] {
        let mut tail = image[PAGE..limit].to_vec();
        tail.resize(length - PAGE, 37);
        tail[PAGE + 17] ^= 1;
        assert_eq!(reuse.page_hashes(&tail, PAGE), bald_macho_sign::page_hashes(&tail));
    }
    assert!(reuse.reused() > 0);
    assert_eq!(reuse.page_hashes(&image[3..limit], 3), bald_macho_sign::page_hashes(&image[3..limit]));
}
#[cfg(unix)]
#[test]
fn later_source_edits_cannot_supply_cached_hashes() {
    use std::os::unix::fs::FileExt as _;
    let (file, image) = predecessor();
    let identity = current(file.as_file()).unwrap();
    let reuse = Reuse::from_file(file.reopen().unwrap(), identity).unwrap();
    // A file's identity tells an edit by its timestamps, which a kernel
    // without fine-grained ones (Linux before 6.13) moves once per tick: an
    // edit within the predecessor's own tick is not told. The edit is made
    // again until its tick is a later one.
    file.as_file().write_all_at(&[99], PAGE as u64).unwrap();
    while current(file.as_file()) == Some(identity) {
        std::thread::sleep(std::time::Duration::from_millis(2));
        file.as_file().write_all_at(&[99], PAGE as u64).unwrap();
    }
    let mut tail = image[PAGE..16 * PAGE + 31].to_vec();
    tail[0] = 99;
    assert_eq!(reuse.page_hashes(&tail, PAGE), bald_macho_sign::page_hashes(&tail));
    assert_eq!(reuse.reused(), 0);
    assert!(Reuse::from_file(file.reopen().unwrap(), identity).is_none());
}
#[test]
fn malformed_and_unsupported_directories_are_rejected() {
    let (_, image) = predecessor();
    let limit = 16 * PAGE + 31;
    let cd = limit + 20;
    for (at, value) in [(cd + 37, 1), (cd + 39, 14), (cd + 16, 255), (limit + 12, 1), (36, 8)] {
        let mut changed = image.clone();
        changed[at] = value;
        assert!(decode(&changed).is_none(), "byte {at}");
    }
    for size in [0, 4, 31, limit, image.len() - 1] {
        assert!(decode(&image[..size]).is_none());
    }
}
