//! Round-34 audit of `-l` library search (LIBSEARCH).

use bald_input_cache_state::CacheRecorder;
use bald_input_libsearch::LibrarySearch;
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use std::path::PathBuf;

/// Severity: wrong-output (rejection).
///
/// Reference rule: GNU ld (2.42 native, 2.44 x86-64) opens each search
/// candidate with `bfd_openr`/`bfd_check_format`; a directory that happens to
/// be named `libfoo.so` fails to open, so the search goes on to `libfoo.a` in
/// the same directory and then to later `-L` directories (`--verbose`:
/// "attempt to open d/libfoo.so failed", "attempt to open d/libfoo.a
/// succeeded"). LLD 23 checks only `fs::exists` and fails ("cannot open
/// d/libfoo.so: Is a directory"), which bald's ld.lld personality matches.
///
/// Repro: `mkdir d/libfoo.so; ar rcs d/libfoo.a foo.o; ld start.o -Ld -lfoo`
/// links with GNU ld; bald (GNU personality) picks the directory and fails
/// "cannot read d/libfoo.so: Is a directory".
///
/// Offending code: `crates/bald-input-libsearch/src/lib.rs`
/// `LibrarySearch::probe_compatible` / `probe` (existence, not openability, of
/// the candidate).
#[test]
fn a34_libsearch_04_gnu_search_skips_a_directory_named_like_a_library() {
    let root = tempfile::tempdir().unwrap();
    let first = root.path().join("first");
    let second = root.path().join("second");
    std::fs::create_dir_all(first.join("libfoo.so")).unwrap();
    std::fs::write(first.join("libfoo.a"), b"!<arch>\n").unwrap();
    std::fs::create_dir_all(second.join("libbar.so")).unwrap();
    let third = root.path().join("third");
    std::fs::create_dir_all(&third).unwrap();
    std::fs::write(third.join("libbar.a"), b"!<arch>\n").unwrap();
    let storage = LinkStorage::new();
    let context = InputContext::new(&storage, CacheRecorder::disabled(), false, false, None);
    let dirs: Vec<PathBuf> = vec![first.clone(), second.clone(), third.clone()];
    let search = LibrarySearch::new(&dirs);
    assert_eq!(search.find(&context, "foo", false).unwrap(), first.join("libfoo.a"));
    assert_eq!(search.find(&context, "bar", false).unwrap(), third.join("libbar.a"));
    std::fs::create_dir_all(second.join("exact.o")).unwrap();
    std::fs::write(third.join("exact.o"), b"").unwrap();
    assert_eq!(search.find(&context, ":exact.o", false).unwrap(), third.join("exact.o"));
}
