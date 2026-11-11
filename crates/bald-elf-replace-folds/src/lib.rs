//! What identical code folding did in a full link, kept beside the cache
//! for the re-placing patch (`docs/elf-incremental.md`).
//!
//! A folded section has no bytes of its own in the image: its symbols are
//! at its representative's. The image does not say which sections those
//! are, and a patch that rewrote or freed a representative would change
//! what every section folded into it is. So a full link under `--icf`
//! records the representatives' places and the folded sections' symbols.

use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"BALDFLD\x01";

/// One full link's folds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Folds {
    /// The file extents (offset, size) that sections were folded into,
    /// sorted: the bytes there are other sections' too.
    pub held: Vec<(u64, u64)>,
    /// The `.symtab` entries of the symbols folded sections define, sorted.
    pub folded: Vec<u32>,
}

fn path(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".elf-folds")
}

impl Folds {
    pub fn new(mut held: Vec<(u64, u64)>, mut folded: Vec<u32>) -> Self {
        held.sort_unstable();
        held.dedup();
        folded.sort_unstable();
        folded.dedup();
        Self { held, folded }
    }

    /// Whether the extent takes part in a fold: it overlaps one that
    /// sections were folded into.
    pub fn holds(&self, offset: u64, size: u64) -> bool {
        let after = self.held.partition_point(|&(at, _)| at < offset.saturating_add(size.max(1)));
        self.held[..after].iter().rev().take_while(|&&(at, len)| at.saturating_add(len.max(1)) > offset).count() != 0
    }

    /// Whether the `.symtab` entry is a folded section's symbol.
    pub fn folded(&self, symbol: u32) -> bool {
        self.folded.binary_search(&symbol).is_ok()
    }

    fn encode(&self, generation: [u8; 16]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&generation);
        bytes.extend_from_slice(&(self.held.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&(self.folded.len() as u64).to_le_bytes());
        for &(offset, size) in &self.held {
            bytes.extend_from_slice(&offset.to_le_bytes());
            bytes.extend_from_slice(&size.to_le_bytes());
        }
        for symbol in &self.folded {
            bytes.extend_from_slice(&symbol.to_le_bytes());
        }
        bytes
    }

    fn decode(bytes: &[u8], generation: &[u8; 16]) -> Option<Self> {
        let word = |at: usize| Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
        if bytes.get(..8)? != MAGIC || bytes.get(8..24)? != generation {
            return None;
        }
        let (held, folded) = (usize::try_from(word(24)?).ok()?, usize::try_from(word(32)?).ok()?);
        let symbols = 40usize.checked_add(held.checked_mul(16)?)?;
        if bytes.len() != symbols.checked_add(folded.checked_mul(4)?)? {
            return None;
        }
        let held = (0..held).map(|i| Some((word(40 + i * 16)?, word(48 + i * 16)?))).collect::<Option<_>>()?;
        let folded = bytes[symbols..].as_chunks::<4>().0.iter().map(|word| u32::from_le_bytes(*word)).collect();
        Some(Self { held, folded })
    }

    /// Leave the folds of the full link that records `generation` beside
    /// `cache`, or none where it folded nothing.
    pub fn write(&self, cache: &Path, generation: [u8; 16]) {
        let path = path(cache);
        if self.held.is_empty() && self.folded.is_empty() {
            let _ = std::fs::remove_file(&path);
            return;
        }
        let temporary = bald_input_cache_io::side_file(&path, ".tmp");
        if std::fs::write(&temporary, self.encode(generation)).is_err() || std::fs::rename(&temporary, &path).is_err() {
            let _ = std::fs::remove_file(&path);
        }
    }

    /// The folds of the full link whose cache has `generation`. A link
    /// that folded nothing left none; `Err` if what is there is another
    /// link's or unreadable.
    pub fn read(cache: &Path, generation: &[u8; 16]) -> Result<Option<Self>, String> {
        match std::fs::read(path(cache)) {
            Ok(bytes) => {
                Self::decode(&bytes, generation).map(Some).ok_or_else(|| "the fold record is another link's".into())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err("the fold record is unreadable".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Folds;

    #[test]
    fn folds_round_trip_and_answer_for_extents_and_symbols() {
        let folds = Folds::new(vec![(400, 16), (100, 8), (100, 8)], vec![9, 3, 3]);
        assert_eq!((folds.held.len(), folds.folded.len()), (2, 2));
        assert!(folds.holds(96, 8) && folds.holds(107, 1) && folds.holds(0, 1000));
        assert!(!folds.holds(108, 8) && !folds.holds(92, 8) && !folds.holds(416, 4));
        assert!(folds.folded(3) && !folds.folded(4));
        let directory = tempfile::tempdir().unwrap();
        let cache = directory.path().join("out.bald-cache");
        assert_eq!(Folds::read(&cache, &[1; 16]), Ok(None));
        folds.write(&cache, [1; 16]);
        assert_eq!(Folds::read(&cache, &[1; 16]), Ok(Some(folds)));
        assert!(Folds::read(&cache, &[2; 16]).is_err());
        Folds::default().write(&cache, [1; 16]);
        assert_eq!(Folds::read(&cache, &[1; 16]), Ok(None));
    }
}
