//! Share SIMD substring searches for large lists of `*literal*` patterns.

use aho_corasick::packed::Searcher;

use crate::Pattern;

#[derive(Clone, Debug)]
pub struct StarSet {
    searcher: Searcher,
    fallback: Vec<Pattern>,
}

impl StarSet {
    /// Exact names and `*` retain their caller's separate priority rules.
    /// Only unanchored single literals share the packed search. Anchored and
    /// multi-part globs retain their original complete matcher.
    pub fn new(patterns: &[Pattern]) -> Option<Self> {
        let mut needles = Vec::new();
        let mut fallback = Vec::new();
        for pattern in patterns {
            if let Pattern::StarGlob(glob) = pattern
                && glob.prefix == 0
                && glob.suffix == 0
                && glob.pieces.len() == 1
                && glob.pieces[0].needle().len() >= 3
            {
                needles.push(glob.pieces[0].needle());
            } else if pattern.is_wildcard() && !matches!(pattern, Pattern::Any) {
                fallback.push(pattern.clone());
            }
        }
        // Keep construction and storage bounded. Unsupported CPUs or pattern
        // shapes retain the ordinary matcher when packed construction fails.
        if !(8..=64).contains(&needles.len())
            || needles.iter().map(|p| p.len()).sum::<usize>() > 1024
        {
            return None;
        }
        let searcher = Searcher::new(&needles)?;
        if searcher.memory_usage() > 256 << 10 {
            return None;
        }
        Some(Self { searcher, fallback })
    }

    pub fn matches(&self, name: &[u8]) -> bool {
        self.searcher.find(name).is_some()
            || self.fallback.iter().any(|pattern| pattern.matches(name))
    }
}
