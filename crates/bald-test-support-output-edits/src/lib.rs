use bald_test_support_relink::coarse_mount::CoarseMount;
#[cfg(unix)]
pub use bald_test_support_verdict::Verdict;
use std::path::Path;

/// Flip `path`'s byte at `at(length)` in place, keeping its size.
#[cfg(unix)]
fn flip_byte(path: &Path, at: fn(usize) -> usize) {
    let bytes = std::fs::read(path).unwrap();
    let index = at(bytes.len());
    let file = std::fs::File::options().write(true).open(path).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&file, &[bytes[index] ^ 1], index as u64).unwrap();
}

/// One byte changed in place, the mtime put back (`touch -r`): only the
/// ctime tells.
pub fn flip_byte_keeping_mtime(path: &Path, at: fn(usize) -> usize) {
    let mtime = std::fs::metadata(path).unwrap().modified().unwrap();
    let mut bytes = std::fs::read(path).unwrap();
    let index = at(bytes.len());
    bytes[index] ^= 1;
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(path, &bytes).unwrap();
    std::fs::File::options().write(true).open(path).unwrap().set_modified(mtime).unwrap();
}

pub fn verdict(stats: &str) -> Verdict {
    if stats.contains("null-link") {
        Verdict::Null
    } else if stats.contains("patch-link") {
        Verdict::Patch
    } else {
        Verdict::Full
    }
}

/// On a filesystem with coarse times the cache records the output's digest,
/// which full links and patches take from the bytes they wrote rather than
/// read back: the untouched output null-links against it, and an edit
/// within the tick, which moves no time, relinks. `link` links `output` and
/// returns bald's `--stats` stderr; `edit` changes an input so that the next
/// link patches; `at` picks the byte the edits flip.
#[cfg(unix)]
pub fn coarse_times_prove_the_output(
    output: &Path,
    at: fn(usize) -> usize,
    link: impl Fn() -> String,
    edit: impl FnOnce(),
) {
    let expect = |want: Verdict, what: &str| {
        let stats = link();
        assert_eq!(verdict(&stats), want, "{what}:\n{stats}");
    };
    CoarseMount::start_of_second();
    expect(Verdict::Full, "first link");
    let image = std::fs::read(output).unwrap();
    flip_byte(output, at);
    expect(Verdict::Full, "edited after a full link");
    assert_eq!(std::fs::read(output).unwrap(), image);
    expect(Verdict::Null, "the written digest proves it");
    CoarseMount::start_of_second();
    edit();
    expect(Verdict::Patch, "patch");
    let patched = std::fs::read(output).unwrap();
    expect(Verdict::Null, "the patched digest proves it");
    flip_byte(output, at);
    expect(Verdict::Full, "edited after a patch");
    assert_eq!(std::fs::read(output).unwrap(), patched);
}
