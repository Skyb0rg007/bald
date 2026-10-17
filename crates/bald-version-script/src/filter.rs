use bald_symbol_pattern::Pattern;

/// Negative filter for anchored wildcard prefixes. Hash collisions only
/// request the original matcher; they never decide whether a name matches.
#[derive(Clone, Debug, Default)]
pub(super) struct Wildcards {
    pairs: [u64; 4],
    short: [u64; 4],
    other: bool,
    star: bool,
}

impl Wildcards {
    pub(super) fn new(patterns: &[Pattern]) -> Self {
        let mut filter = Self::default();
        for pattern in patterns {
            match pattern {
                Pattern::Exact(_) => {}
                Pattern::Any => filter.star = true,
                Pattern::Prefix(prefix) => match prefix.as_bytes() {
                    [first, second, ..] => {
                        let bit = pair(*first, *second);
                        filter.pairs[bit / 64] |= 1 << (bit % 64);
                    }
                    [first] => filter.short[*first as usize / 64] |= 1 << (*first % 64),
                    [] => filter.other = true,
                },
                Pattern::Suffix(_) | Pattern::StarGlob(_) | Pattern::Glob(_) => {
                    filter.other = true;
                }
            }
        }
        filter
    }

    pub(super) fn matches(&self, patterns: &[Pattern], name: &[u8]) -> (bool, bool) {
        let possible = self.other
            || name
                .first()
                .is_some_and(|&first| self.short[first as usize / 64] & (1 << (first % 64)) != 0)
            || name.get(..2).is_some_and(|prefix| {
                let bit = pair(prefix[0], prefix[1]);
                self.pairs[bit / 64] & (1 << (bit % 64)) != 0
            });
        (
            possible
                && patterns.iter().any(|pattern| {
                    !matches!(pattern, Pattern::Exact(_) | Pattern::Any) && pattern.matches(name)
                }),
            self.star,
        )
    }
}

fn pair(first: u8, second: u8) -> usize {
    ((first as usize).wrapping_mul(33) ^ second as usize) & 255
}

#[cfg(test)]
#[path = "../tests/support/filter.rs"]
mod tests;
