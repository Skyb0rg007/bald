//! A handful of exact names, matched against globals by their parse-time
//! length and route sample before any name is read.
//!
//! Scans for a few `--wrap` spellings visit millions of globals; reading each
//! name is a string-table cache miss, while `GsymMeta` rows stream.

pub struct Routes {
    /// Sorted by `(length, route)`, stably, so equal names keep their order.
    rows: Vec<(u32, u64, Box<[u8]>, usize)>,
    lengths: u64,
    long: bool,
}

impl Routes {
    /// Each name with the value `find` returns for it.
    pub fn new<'n>(names: impl IntoIterator<Item = (&'n [u8], usize)>) -> Self {
        let mut rows: Vec<_> = (names.into_iter())
            .map(|(name, value)| (name.len() as u32, bald_input_name::name_bytes_hash(name), name.into(), value))
            .collect();
        // `--wrap` can name tens of thousands of symbols: keep lookups logarithmic.
        rows.sort_by_key(|&(len, route, ..)| (len, route));
        let lengths = rows.iter().fold(0u64, |mask, &(len, ..)| mask | 1u64.checked_shl(len).unwrap_or(0));
        let long = rows.iter().any(|&(len, ..)| len >= u64::BITS);
        Self { rows, lengths, long }
    }

    /// Whether some name has length `len` and route sample `route`: a
    /// candidate the caller confirms by name.
    #[inline]
    pub fn sampled(&self, len: u32, route: u64) -> bool {
        (self.long || self.lengths & 1u64.checked_shl(len).unwrap_or(0) != 0) && !self.candidates(len, route).is_empty()
    }

    /// The rows with length `len` and route sample `route`, in insertion order.
    fn candidates(&self, len: u32, route: u64) -> &[(u32, u64, Box<[u8]>, usize)] {
        let start = self.rows.partition_point(|&(row_len, row_route, ..)| (row_len, row_route) < (len, route));
        let rest = &self.rows[start..];
        &rest[..rest.partition_point(|&(row_len, row_route, ..)| (row_len, row_route) == (len, route))]
    }

    /// The value of the name with length `len` and route sample `route`,
    /// confirmed against `name`, which is read only for a sampled match.
    #[inline]
    pub fn find<'a>(&self, len: u32, route: u64, name: impl FnOnce() -> &'a [u8]) -> Option<usize> {
        if !self.long && self.lengths & 1u64.checked_shl(len).unwrap_or(0) == 0 {
            return None;
        }
        let candidates = self.candidates(len, route);
        if candidates.is_empty() {
            return None;
        }
        let name = name();
        candidates.iter().find(|row| *row.2 == *name).map(|row| row.3)
    }
}

#[cfg(test)]
mod tests {
    use super::Routes;

    #[test]
    fn finds_exact_names_only() {
        let long = [b'x'; 80];
        let routes = Routes::new([(b"malloc".as_slice(), 3), (b"__real_free".as_slice(), 7), (long.as_slice(), 9)]);
        let find = |name: &[u8]| routes.find(name.len() as u32, bald_input_name::name_bytes_hash(name), || name);
        assert_eq!(find(b"malloc"), Some(3));
        assert_eq!(find(b"__real_free"), Some(7));
        assert_eq!(find(&long), Some(9));
        assert_eq!(find(b"mallod"), None);
        assert_eq!(find(b"free"), None);
        assert!(routes.sampled(6, bald_input_name::name_bytes_hash(b"malloc")));
        assert!(!routes.sampled(6, bald_input_name::name_bytes_hash(b"mallod")));
        assert_eq!(routes.find(6, bald_input_name::name_bytes_hash(b"malloc"), || b"mallod"), None);
    }
}
