//! Attempts that keep being refused are spaced out.
//!
//! A build whose every edit is refused (one that compiles a directory at a
//! time into objects no patch places sooner than a link, DuckDB's) paid
//! for the proof and the refusal on every link: 200 ms of each 480 ms
//! link, where a link without `--incremental` takes 270. After three
//! refusals in a row that each took long enough to matter, the next four
//! links are not tried; refused again, the next eight, then sixteen. A
//! patch that is made starts the count again.
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A refusal sooner than this costs a link too little to count.
const COSTLY: Duration = Duration::from_millis(50);

/// The refusals in a row a cache's links have met, and the links still to
/// pass before the next attempt.
pub struct Record {
    path: Option<PathBuf>,
    refused: u32,
    skip: u32,
}

impl Record {
    pub fn of(cache: Option<&Path>) -> Self {
        let path = cache.map(|cache| bald_input_cache_io::side_file(cache, ".elf-refused"));
        let bytes = path.as_deref().and_then(|path| std::fs::read(path).ok()).filter(|bytes| bytes.len() == 8);
        let word = |at: usize| {
            bytes.as_deref().and_then(|bytes| bytes.get(at..at + 4)?.try_into().ok()).map(u32::from_le_bytes)
        };
        Self { path, refused: word(0).unwrap_or(0), skip: word(4).unwrap_or(0) }
    }

    fn write(&self) {
        if let Some(path) = &self.path {
            let bytes = [self.refused.to_le_bytes(), self.skip.to_le_bytes()].concat();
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
        if took >= COSTLY {
            self.refused = self.refused.saturating_add(1);
            self.skip = match self.refused {
                0..=2 => 0,
                3 => 4,
                4 => 8,
                _ => 16,
            };
            self.write();
        }
    }

    /// A patch was made.
    pub fn placed(self) {
        if let Some(path) = self.path.filter(|_| self.refused != 0) {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{COSTLY, Record};

    #[test]
    fn refusals_in_a_row_space_the_attempts_out() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("out.bald-cache");
        let of = || Record::of(Some(&cache));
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
        // Refused again: eight, then sixteen, and no more than that.
        for skipped in [8, 16, 16] {
            of().refused(COSTLY);
            assert_eq!((0..20).filter(|_| of().skips().is_some()).count(), skipped);
        }
        // A patch starts over.
        of().placed();
        of().refused(COSTLY);
        assert!(of().skips().is_none());
    }
}
