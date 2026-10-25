//! First matching names, indexed after repeated symbol scans become expensive.
use bald_wasm_object::object::Symbol;

pub(crate) struct Names<'s, 'a, const KIND: u8> {
    symbols: &'s [Symbol<'a>],
    base: usize,
    len: usize,
    scanned: usize,
    indexed: Option<Vec<Option<&'a str>>>,
}
impl<'s, 'a, const KIND: u8> Names<'s, 'a, KIND> {
    pub(crate) fn new(symbols: &'s [Symbol<'a>], base: usize, len: usize) -> Self {
        Self {
            symbols,
            base,
            len,
            scanned: 0,
            indexed: None,
        }
    }

    #[inline]
    pub(crate) fn get(&mut self, local: usize) -> &'a str {
        if self.len <= 16 || self.symbols.len() <= 64 {
            return self
                .symbols
                .iter()
                .find(|s| Self::matches(s) && s.index as usize == self.base + local)
                .map_or("<anonymous>", |s| s.name);
        }
        self.large(local)
    }

    #[inline(never)]
    fn large(&mut self, local: usize) -> &'a str {
        if self.indexed.is_none() && self.scanned >= self.symbols.len().saturating_mul(2) {
            self.indexed = Some(index::<KIND>(self.symbols, self.base, self.len));
        }
        if let Some(names) = &self.indexed {
            return names[local].unwrap_or("<anonymous>");
        }
        let found = self
            .symbols
            .iter()
            .position(|s| Self::matches(s) && s.index as usize == self.base + local);
        self.scanned = self
            .scanned
            .saturating_add(found.map_or(self.symbols.len(), |at| at + 1));
        found.map_or("<anonymous>", |at| self.symbols[at].name)
    }

    fn matches(symbol: &Symbol<'_>) -> bool {
        symbol.kind == KIND && (KIND == 0 || !symbol.undefined())
    }
}

#[inline(never)]
fn index<'a, const KIND: u8>(
    symbols: &[Symbol<'a>],
    base: usize,
    len: usize,
) -> Vec<Option<&'a str>> {
    let mut names = vec![None; len];
    for symbol in symbols
        .iter()
        .filter(|s| s.kind == KIND && (KIND == 0 || !s.undefined()))
    {
        if let Some(slot) = (symbol.index as usize)
            .checked_sub(base)
            .and_then(|i| names.get_mut(i))
        {
            slot.get_or_insert(symbol.name);
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_first_symbol_scans_for_sparse_dense_and_repeated_queries() {
        let labels = ["", "first", "second", "<anonymous>", "é", "alias"];
        for len in [0, 1, 16, 17, 64, 129] {
            for seed in 0..16u64 {
                let mut rng = seed + 1;
                let mut symbols = Vec::new();
                for _ in 0..len * 8 + 3 {
                    rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                    symbols.push(Symbol {
                        kind: [0, 1, 2, 4, 5][(rng >> 32) as usize % 5],
                        flags: if rng & 8 == 0 { 0x10 } else { 0 },
                        index: ((rng >> 24) as usize % (len + 7)) as u32,
                        name: labels[(rng >> 48) as usize % labels.len()],
                        offset: 0,
                        size: 0,
                        alignment: 0,
                    });
                }
                // Out-of-range indices must never become vector sizes.
                symbols.push(Symbol {
                    index: u32::MAX,
                    ..symbols[0].clone()
                });
                fn check<const KIND: u8>(symbols: &[Symbol<'_>], len: usize, seed: u64) {
                    for base in [0, 3, 8] {
                        for limit in [0, 1, 8, 9, 16, usize::MAX] {
                            let queries: Vec<_> = (0..len)
                                .rev()
                                .chain(0..len)
                                .chain(0..len)
                                .take(limit)
                                .collect();
                            let expected: Vec<_> = queries
                                .iter()
                                .map(|&local| {
                                    symbols
                                        .iter()
                                        .find(|s| {
                                            s.kind == KIND
                                                && (KIND == 0 || !s.undefined())
                                                && s.index as usize == base + local
                                        })
                                        .map_or("<anonymous>", |s| s.name)
                                })
                                .collect();
                            let mut actual = Vec::new();
                            let mut names = Names::<KIND>::new(symbols, base, len);
                            for local in queries {
                                actual.push(names.get(local).to_owned());
                            }
                            assert_eq!(actual, expected, "{len} {seed} {KIND} {base} {limit}");
                        }
                    }
                }
                check::<0>(&symbols, len, seed);
                check::<2>(&symbols, len, seed);
                check::<4>(&symbols, len, seed);
            }
        }
    }
}
