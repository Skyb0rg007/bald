//! What the last attempts at a patch came to, kept beside the cache.
//!
//! Some projects' edits are always more than a patch places: a generic
//! library every other crate instantiates changes most of the program's
//! code with one line. Each attempt reads the changed objects and plans
//! before it finds that out, and the link runs in full after it: twice a
//! plain link's time. So an attempt that fails for the edit's size is
//! noted, with how many files had changed; after two in a row, a relink
//! with as many changed files or more links in full at once, and only
//! every eighth tries again.
use std::path::{Path, PathBuf};

/// The attempts in a row that failed for their size, the fewest changed
/// files among them, and the relinks passed over since.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Memo {
    failed: u64,
    least: u64,
    passed: u64,
}

fn path(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".elf-declined")
}

fn load(cache: &Path) -> Memo {
    let word =
        |bytes: &[u8], at: usize| bytes.get(at..at + 8).and_then(|word| word.try_into().ok()).map(u64::from_le_bytes);
    let read =
        |bytes: Vec<u8>| Some(Memo { failed: word(&bytes, 0)?, least: word(&bytes, 8)?, passed: word(&bytes, 16)? });
    std::fs::read(path(cache)).ok().and_then(read).unwrap_or_default()
}

fn save(cache: &Path, memo: Memo) {
    if memo == Memo::default() {
        let _ = std::fs::remove_file(path(cache));
        return;
    }
    let bytes: Vec<u8> = [memo.failed, memo.least, memo.passed].iter().flat_map(|word| word.to_le_bytes()).collect();
    let _ = std::fs::write(path(cache), bytes);
}

/// Whether a relink with `changed` changed files should not be tried as
/// a patch: the last two that were as large failed for their size.
pub fn passes(cache: &Path, changed: usize) -> bool {
    let memo = load(cache);
    let pass = memo.failed >= 2 && changed as u64 >= memo.least && memo.passed < 7;
    if pass {
        save(cache, Memo { passed: memo.passed + 1, ..memo });
    }
    pass
}

/// Note what the attempt with `changed` changed files came to: `reason`
/// is why it failed, if it did.
pub fn note(cache: &Path, changed: usize, reason: Option<&str>) {
    let memo = load(cache);
    let size =
        |reason: &str| reason.contains("a patch segment is full") || reason.contains("which a full link places sooner");
    match reason {
        // A patch was made: such edits are worth trying.
        None => save(cache, Memo::default()),
        Some(reason) if size(reason) => {
            let least = if memo.failed == 0 { changed as u64 } else { memo.least.min(changed as u64) };
            save(cache, Memo { failed: memo.failed + 1, least, passed: 0 });
        }
        // Another reason says nothing of the next edit's size.
        Some(_) => {}
    }
}

#[test]
fn two_failures_for_size_pass_over_the_relinks_as_large() {
    let directory = tempfile::tempdir().unwrap();
    let cache = directory.path().join("out.bald-cache");
    assert!(!passes(&cache, 40));
    note(&cache, 40, Some("a patch segment is full"));
    note(&cache, 44, Some("an import lost its last strong reference"));
    assert!(!passes(&cache, 40));
    note(&cache, 44, Some("the edit changes 300 objects, more than 256, which a full link places sooner"));
    // As large: passed over seven times, then tried again.
    assert!(!passes(&cache, 3));
    assert_eq!((0..9).filter(|_| passes(&cache, 41)).count(), 7);
    note(&cache, 41, Some("a patch segment is full"));
    assert!(passes(&cache, 40));
    // A patch that is made clears the note.
    note(&cache, 2, None);
    assert!(!passes(&cache, 400) && !path(&cache).exists());
}
