//! The caches of binaries cargo no longer builds.
//!
//! cargo names a binary `<name>-<hash>`, and the hash follows the crate's
//! dependencies and features: a change to either and the next build links
//! `<name>-<other hash>`, with a cold cache, and never touches the old
//! binary again. An `--incremental` link keeps beside each a cache and a
//! copy of the output, as large as the binary together or larger; a day's
//! work on a large program left tens of gigabytes of them.
//!
//! After a link of such a binary, the caches of the same name with other
//! hashes go, but for the few used last (a test binary and a benchmark of
//! the crate are built in turn with it) and any used within the hour. The
//! old binaries are cargo's, and stay.
use std::path::Path;
use std::time::{Duration, SystemTime};

/// The other hashes' caches kept whatever their age.
const KEPT: usize = 3;
/// A cache used this recently is kept too.
const RECENT: Duration = Duration::from_secs(60 * 60);

/// `<name>` and `<hash>` of a file name cargo gave a binary.
fn parts(name: &str) -> Option<(&str, &str)> {
    let (stem, hash) = name.rsplit_once('-')?;
    let hexadecimal = hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (!stem.is_empty() && hexadecimal).then_some((stem, hash))
}

/// Remove what the links of `output`'s other hashes kept beside them, if
/// `cache` is beside `output` under its name. Best effort.
pub fn sweep(output: &Path, cache: &Path) {
    sweep_at(output, cache, SystemTime::now());
}

fn sweep_at(output: &Path, cache: &Path, now: SystemTime) -> Option<()> {
    let name = output.file_name()?.to_str()?;
    let (stem, hash) = parts(name)?;
    if bald_default_cache::default_cache_path(output).as_deref() == Some(cache) {
        return sweep_directories(cache.parent()?, stem, hash, now);
    }
    let directory = output.parent().filter(|_| cache.parent() == output.parent())?;
    let directory = if directory.as_os_str().is_empty() { Path::new(".") } else { directory };
    // What the cache's name adds to the output's: its side files add more.
    let suffix = cache.file_name()?.to_str()?.strip_prefix(name).filter(|suffix| !suffix.is_empty())?;
    let prefix = format!("{stem}-");
    let names: Vec<String> = (std::fs::read_dir(directory).ok()?)
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|entry| entry.starts_with(&prefix))
        .collect();
    // Each other hash's cache, with when a link last wrote it.
    let other = |entry: &String| {
        let other = entry.strip_prefix(&prefix)?.strip_suffix(suffix)?;
        (parts(entry.strip_suffix(suffix)?)? == (stem, other) && other != hash).then_some(())?;
        let written = std::fs::symlink_metadata(directory.join(entry)).ok().filter(|m| m.is_file())?.modified().ok()?;
        Some((written, format!("{prefix}{other}{suffix}")))
    };
    let mut caches: Vec<(SystemTime, String)> = names.iter().filter_map(other).collect();
    caches.sort_unstable_by(|a, b| b.cmp(a));
    for (written, cache) in caches.into_iter().skip(KEPT) {
        if now.duration_since(written).is_ok_and(|age| age > RECENT) {
            for entry in names.iter().filter(|entry| entry.starts_with(&cache)) {
                let _ = std::fs::remove_file(directory.join(entry));
            }
        }
    }
    Some(())
}

/// [`sweep_at`] for the default caches: each in a directory of its own
/// beside its binary (`<name>-<hash>.bald-cache.d`), last written when its
/// cache file was.
fn sweep_directories(cache_directory: &Path, stem: &str, hash: &str, now: SystemTime) -> Option<()> {
    let directory = cache_directory.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let suffix = bald_default_cache::CACHE_DIRECTORY_SUFFIX;
    let prefix = format!("{stem}-");
    let other = |entry: std::fs::DirEntry| {
        let entry = entry.file_name().into_string().ok()?;
        let binary = entry.strip_suffix(suffix)?;
        let (other_stem, other) = parts(binary)?;
        (other_stem == stem && other != hash).then_some(())?;
        let cache = directory.join(&entry).join(format!("{binary}.bald-cache"));
        let written = std::fs::symlink_metadata(cache).ok().filter(|m| m.is_file())?.modified().ok()?;
        Some((written, entry))
    };
    let mut caches: Vec<(SystemTime, String)> = (std::fs::read_dir(directory).ok()?)
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_str().is_some_and(|name| name.starts_with(&prefix)))
        .filter_map(other)
        .collect();
    caches.sort_unstable_by(|a, b| b.cmp(a));
    for (written, cache) in caches.into_iter().skip(KEPT) {
        if now.duration_since(written).is_ok_and(|age| age > RECENT) {
            let _ = std::fs::remove_dir_all(directory.join(cache));
        }
    }
    Some(())
}

#[test]
fn default_caches_of_other_hashes_go_but_the_last_used_and_the_recent() {
    let directory = tempfile::tempdir().unwrap();
    let at = |name: &str| directory.path().join(name);
    let now = SystemTime::now();
    let hash = |n: u32| format!("{n:016x}");
    for n in 1..=6 {
        let binary = format!("tool-{}", hash(n));
        std::fs::write(at(&binary), b"x").unwrap();
        std::fs::create_dir(at(&format!("{binary}.bald-cache.d"))).unwrap();
        for side in ["", ".output"] {
            let file = std::fs::File::create(at(&format!("{binary}.bald-cache.d/{binary}.bald-cache{side}"))).unwrap();
            file.set_modified(now - Duration::from_secs(3600 * u64::from(10 - n))).unwrap();
        }
    }
    let output = at(&format!("tool-{}", hash(9)));
    let cache = bald_default_cache::default_cache_path(&output).unwrap();
    sweep_at(&output, &cache, now);
    for n in 1..=6 {
        assert!(at(&format!("tool-{}", hash(n))).exists());
        assert_eq!(at(&format!("tool-{}.bald-cache.d", hash(n))).exists(), n > 3, "{n}");
    }
}

#[test]
fn caches_of_other_hashes_go_but_the_last_used_and_the_recent() {
    let directory = tempfile::tempdir().unwrap();
    let at = |name: &str| directory.path().join(name);
    let now = SystemTime::now();
    let hash = |n: u32| format!("{n:016x}");
    // Six other hashes, the first used longest ago, and one of another name.
    for n in 1..=6 {
        for side in ["", ".bald-cache", ".bald-cache.output", ".bald-cache.output.stamp"] {
            let file = std::fs::File::create(at(&format!("tool-{}{side}", hash(n)))).unwrap();
            file.set_modified(now - Duration::from_secs(3600 * u64::from(10 - n))).unwrap();
        }
    }
    for name in [format!("other-{}.bald-cache", hash(1)), format!("tool-{}", hash(9)), "tool-short.bald-cache".into()] {
        let file = std::fs::File::create(at(&name)).unwrap();
        file.set_modified(now - Duration::from_secs(3600 * 100)).unwrap();
    }
    let output = at(&format!("tool-{}", hash(9)));
    // A cache elsewhere says nothing of what is beside the output.
    sweep_at(&output, Path::new("/elsewhere/cache"), now);
    assert!(at(&format!("tool-{}.bald-cache", hash(1))).exists());
    sweep_at(&output, &at(&format!("tool-{}.bald-cache", hash(9))), now);
    for n in 1..=6 {
        // The binaries stay; the three used last keep their caches.
        assert!(at(&format!("tool-{}", hash(n))).exists());
        for side in [".bald-cache", ".bald-cache.output", ".bald-cache.output.stamp"] {
            assert_eq!(at(&format!("tool-{}{side}", hash(n))).exists(), n > 3, "{n}{side}");
        }
    }
    assert!(at(&format!("other-{}.bald-cache", hash(1))).exists());
    assert!(at("tool-short.bald-cache").exists());
    // Used within the hour, a fourth stays.
    let file = std::fs::File::options().write(true).open(at(&format!("tool-{}.bald-cache", hash(4)))).unwrap();
    file.set_modified(now - Duration::from_secs(3600 * 20)).unwrap();
    let recent = std::fs::File::create(at(&format!("tool-{}.bald-cache", hash(7)))).unwrap();
    recent.set_modified(now - Duration::from_secs(60)).unwrap();
    for n in [5, 6] {
        let file = std::fs::File::options().write(true).open(at(&format!("tool-{}.bald-cache", hash(n)))).unwrap();
        file.set_modified(now - Duration::from_secs(30)).unwrap();
    }
    let older = std::fs::File::create(at(&format!("tool-{}.bald-cache", hash(8)))).unwrap();
    older.set_modified(now - Duration::from_secs(90)).unwrap();
    sweep_at(&output, &at(&format!("tool-{}.bald-cache", hash(9))), now);
    assert!(at(&format!("tool-{}.bald-cache", hash(8))).exists());
    assert!(!at(&format!("tool-{}.bald-cache", hash(4))).exists());
}
