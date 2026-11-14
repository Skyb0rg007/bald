//! Attempts that keep being refused are spaced out.
//!
//! A build whose every edit is refused (one that compiles a directory at a
//! time into objects no patch places sooner than a link, DuckDB's) paid
//! for the proof and the refusal on every link: 200 ms of each 480 ms
//! link, where a link without `--incremental` takes 270. After three
//! refusals in a row that each took long enough to matter, the next four
//! links are not tried; refused again, the next eight, and so on to 64. A
//! patch that is made starts the count again, unless it took longer than
//! the link in full last did: it is counted with the refusals, for the
//! link it kept waiting would have been sooner (a 12 MiB edit of DuckDB
//! took a patch 630 ms and takes a link 260). An attempt that took twice
//! what the link in full does, patched or refused, is spaced out at once.
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A refusal sooner than this costs a link too little to count.
const COSTLY: Duration = Duration::from_millis(50);

/// The refusals in a row a cache's links have met, and the links still to
/// pass before the next attempt.
pub struct Record {
    path: Option<PathBuf>,
    refused: u32,
    skip: u32,
    /// What the last link in full took, in milliseconds; 0 if none is known.
    full: u32,
}

impl Record {
    /// The record beside `cache`; none where `BALD_REPLACE_SPACING=0`. What
    /// a link does must not follow from how long another took where links
    /// are compared with one another: a test suite turns this off.
    pub fn of(cache: Option<&Path>) -> Self {
        let spaced = std::env::var_os("BALD_REPLACE_SPACING").is_none_or(|value| value != "0");
        Self::at(cache.filter(|_| spaced))
    }

    fn at(cache: Option<&Path>) -> Self {
        let path = cache.map(|cache| bald_input_cache_io::side_file(cache, ".elf-refused"));
        let bytes = path.as_deref().and_then(|path| std::fs::read(path).ok()).filter(|bytes| bytes.len() == 12);
        let word = |at: usize| {
            bytes.as_deref().and_then(|bytes| bytes.get(at..at + 4)?.try_into().ok()).map(u32::from_le_bytes)
        };
        Self { path, refused: word(0).unwrap_or(0), skip: word(4).unwrap_or(0), full: word(8).unwrap_or(0) }
    }

    fn write(&self) {
        if let Some(path) = &self.path {
            let bytes = [self.refused.to_le_bytes(), self.skip.to_le_bytes(), self.full.to_le_bytes()].concat();
            let _ = std::fs::write(path, bytes);
        }
    }

    /// Whether this link is one not to try: the refusals met, and the
    /// links left after it.
    pub fn skips(&mut self) -> Option<(u32, u32)> {
        self.skip = self.skip.checked_sub(1)?;
        self.write();
        Some((self.refused, self.skip))
    }

    /// An attempt was refused after `took`.
    pub fn refused(mut self, took: Duration) {
        if let Some(link) = link().as_mut() {
            link.1 = took;
        }
        if took >= COSTLY {
            // One that took twice what the link in full does is as good as
            // three: the next links are not kept waiting to learn it again.
            let twice = self.full != 0 && took >= 4 * COSTLY && took.as_millis() > 2 * u128::from(self.full);
            self.refused = self.refused.saturating_add(1).max(if twice { 3 } else { 0 });
            // Twice as many each time, to 64: a build no patch serves then
            // pays for one attempt in 65 links, and one whose edits become
            // patchable again waits that long at most to find out.
            self.skip = match self.refused {
                0..=2 => 0,
                refused => 4 << (refused - 3).min(4),
            };
            self.write();
        }
    }

    /// A patch was made, in `took`.
    pub fn placed(mut self, took: Duration) {
        if let Some(link) = link().as_mut() {
            link.2 = true;
        }
        if self.full != 0 && took > Duration::from_millis(self.full.into()) + COSTLY {
            return self.refused(took);
        }
        if self.refused != 0 {
            (self.refused, self.skip) = (0, 0);
            self.write();
        }
    }

    /// A link in full was made, in `took`.
    pub fn linked(mut self, took: Duration) {
        self.full = u32::try_from(took.as_millis()).unwrap_or(u32::MAX).max(1);
        self.write();
    }
}

/// When this process's link began to look for a patch, what the attempt
/// took before it was refused, and whether a patch was made instead.
static LINK: Mutex<Option<(Instant, Duration, bool)>> = Mutex::new(None);

fn link() -> std::sync::MutexGuard<'static, Option<(Instant, Duration, bool)>> {
    LINK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A link that may be patched begins: it is measured from here.
pub fn begin() -> Instant {
    link().get_or_insert_with(|| (Instant::now(), Duration::ZERO, false)).0
}

/// The link is done. If it ran in full, what that took, less the attempt
/// at a patch before it, is noted beside `cache` for the next patch to be
/// measured against.
pub fn linked(cache: Option<&Path>) {
    if let Some((began, attempt, false)) = link().take() {
        Record::of(cache).linked(began.elapsed().saturating_sub(attempt));
    }
}

#[cfg(test)]
mod tests {
    use super::{COSTLY, Record};

    #[test]
    fn refusals_in_a_row_space_the_attempts_out() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("out.bald-cache");
        let of = || Record::at(Some(&cache));
        // Quick refusals never count; three costly ones skip four links.
        of().refused(COSTLY / 2);
        assert!(of().skips().is_none());
        for _ in 0..3 {
            assert!(of().skips().is_none());
            of().refused(COSTLY);
        }
        assert_eq!(
            (0..5).map(|_| of().skips()).collect::<Vec<_>>(),
            [Some((3, 3)), Some((3, 2)), Some((3, 1)), Some((3, 0)), None]
        );
        // Refused again: twice as many each time, and no more than 64.
        for skipped in [8, 16, 32, 64, 64] {
            of().refused(COSTLY);
            assert_eq!((0..80).filter(|_| of().skips().is_some()).count(), skipped);
        }
        // A patch starts over.
        of().placed(COSTLY);
        of().refused(COSTLY);
        assert!(of().skips().is_none());
        // One slower than the link in full is no better than a refusal.
        of().linked(COSTLY * 2);
        // (By 50 ms or more: less is no loss to count, and starts over.)
        of().placed(COSTLY * 3);
        for _ in 0..3 {
            assert!(of().skips().is_none());
            of().placed(COSTLY * 4 - COSTLY / 2);
        }
        assert_eq!(of().skips(), Some((3, 3)));
        of().placed(COSTLY);
        assert!(of().skips().is_none());
        // One attempt at more than twice the link's time is enough.
        of().refused(COSTLY * 5);
        assert_eq!(of().skips(), Some((3, 3)));
        of().placed(COSTLY);
        of().placed(COSTLY * 5);
        assert_eq!(of().skips(), Some((3, 3)));
        of().placed(COSTLY);
    }
}
