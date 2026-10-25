//! Which object names name the same rustc codegen unit across builds.
//!
//! rustc names a codegen unit's object `crate-extra.unit.rcgu.o`. Without
//! incremental compilation the unit is readable and numbered,
//! `crate.0123456789abcdef-cgu.N`, and stable from build to build. With it
//! the unit is a 25-character hash, and since Rust 1.86 each invocation
//! appends a random 7-character component, `crate-extra.unit.XXXXXXX.rcgu.o`,
//! that changes on every build. That component is all a rebuild renames.

use std::borrow::Cow;

/// The name `file` (an object's file name or an archive member's name)
/// has in every build: rustc's per-invocation component dropped from a
/// codegen unit's object. Other names are their own.
pub fn unit_name(file: &str) -> Cow<'_, str> {
    let Some(head) = file.strip_suffix(".rcgu.o").and_then(session_head) else {
        return file.into();
    };
    format!("{head}.rcgu.o").into()
}

fn session_head(stem: &str) -> Option<&str> {
    let (head, session) = stem.rsplit_once('.')?;
    (session.len() == 7
        && session
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
        && head.contains('.'))
    .then_some(head)
}

#[derive(PartialEq, Eq)]
struct UnitKey<'a> {
    stem: &'a str,
    codegen: bool,
}
impl<'a> UnitKey<'a> {
    fn new(file: &'a str) -> Self {
        match file.strip_suffix(".rcgu.o") {
            Some(stem) => Self {
                stem: session_head(stem).unwrap_or(stem),
                codegen: true,
            },
            None => Self {
                stem: file,
                codegen: false,
            },
        }
    }
}
impl std::hash::Hash for UnitKey<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(self.stem.as_bytes());
        // Both terminators are impossible within UTF-8. Distinguish the
        // implicit .rcgu.o suffix without constructing a normalized string.
        state.write_u8(if self.codegen { 0xfe } else { 0xff });
    }
}

/// Pair each of `now`'s names with the `recorded` name of the same unit
/// (`unit_name`), by index into `recorded`; `None` is a unit `recorded`
/// lacks. Names sharing a unit, such as an archive's same-named members,
/// pair in order: the k-th of `now` with the k-th of `recorded`.
pub fn match_units<'a>(
    recorded: impl IntoIterator<Item = &'a str>,
    now: impl IntoIterator<Item = &'a str>,
) -> Vec<Option<usize>> {
    let recorded = recorded.into_iter();
    let (capacity, upper) = recorded.size_hint();
    // The archive callers supply exact sizes. Keep unsized iterators on
    // separate queues rather than over-allocating a shared link buffer.
    if upper != Some(capacity) {
        return match_unsized(recorded, now);
    }
    if capacity == 0 {
        return now.into_iter().map(|_| None).collect();
    }
    let mut next = Vec::new();
    let mut by_unit: rustc_hash::FxHashMap<UnitKey<'a>, (usize, usize)> =
        rustc_hash::FxHashMap::default();
    for (index, name) in recorded.enumerate() {
        match by_unit.entry(UnitKey::new(name)) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert((index, index));
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let (_, tail) = entry.get_mut();
                // Adjacent occurrences form an implicit range. Only gaps
                // between duplicates need links in the shared buffer.
                if *tail + 1 != index {
                    if next.is_empty() {
                        next.reserve(capacity);
                    }
                    next.resize(next.len().max(*tail + 1), 0);
                    next[*tail] = index;
                }
                *tail = index;
            }
        }
    }
    (now.into_iter())
        .map(|name| {
            let (head, tail) = by_unit.get_mut(&UnitKey::new(name))?;
            let index = *head;
            if index > *tail {
                return None;
            }
            *head = next
                .get(index)
                .copied()
                .filter(|&next| next != 0)
                .unwrap_or(index + 1);
            Some(index)
        })
        .collect()
}

fn match_unsized<'a>(
    recorded: impl Iterator<Item = &'a str>,
    now: impl IntoIterator<Item = &'a str>,
) -> Vec<Option<usize>> {
    let mut by_unit: rustc_hash::FxHashMap<UnitKey<'a>, std::collections::VecDeque<usize>> =
        rustc_hash::FxHashMap::default();
    for (index, name) in recorded.enumerate() {
        by_unit
            .entry(UnitKey::new(name))
            .or_default()
            .push_back(index);
    }
    (now.into_iter())
        .map(|name| by_unit.get_mut(&UnitKey::new(name))?.pop_front())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{match_units, unit_name};

    #[test]
    fn only_the_per_invocation_component_is_dropped() {
        assert_eq!(
            unit_name("rg.02d829b2u57j508eutiwnebzm.0ei4v51.rcgu.o"),
            "rg.02d829b2u57j508eutiwnebzm.rcgu.o"
        );
        assert_eq!(
            unit_name("grep-1f2e.abc123.17lsz2s.rcgu.o"),
            "grep-1f2e.abc123.rcgu.o"
        );
        for name in [
            // Without incremental compilation: numbered units, all kept.
            "a-1234abcd.a.ae7c48acefc6d09a-cgu.0.rcgu.o",
            "a-1234abcd.a.ae7c48acefc6d09a-cgu.12.rcgu.o",
            // Before Rust 1.86, or the allocator shim: no component.
            "main-ffff.akuqbmnvthji7ok6w697wifk6.rcgu.o",
            "rg.02d829b2u57j508eutiwnebzm.rcgu.o",
            // A 7-character unit is no per-invocation component.
            "a-1234abcd.abcdefg.rcgu.o",
            "rg.cgu.UPPERCA.rcgu.o",
            "offset.o",
            "x.rcgu.o",
        ] {
            assert_eq!(unit_name(name), name);
        }
    }

    /// Names a rebuild gives the same unit match; names of different
    /// units never do, whatever their shape or length.
    #[test]
    fn units_match_across_builds() {
        let same = |a: &str, b: &str| unit_name(a) == unit_name(b);
        // An incremental rebuild renames the per-invocation component only.
        assert!(same(
            "a-1234abcd.11jd5sivzr8zd1erlutcj6h6o.131wxgi.rcgu.o",
            "a-1234abcd.11jd5sivzr8zd1erlutcj6h6o.0nu6zro.rcgu.o",
        ));
        // Non-incremental units of one crate share their second component
        // and differ only by number.
        assert!(!same(
            "a-1234abcd.a.ae7c48acefc6d09a-cgu.0.rcgu.o",
            "a-1234abcd.a.ae7c48acefc6d09a-cgu.1.rcgu.o",
        ));
        // A different unit of the same length is no rename.
        assert!(!same(
            "a-1234abcd.11jd5sivzr8zd1erlutcj6h6o.131wxgi.rcgu.o",
            "a-1234abcd.57lz2kx52zylzgo1gfjr55wbh.0nu6zro.rcgu.o",
        ));
        // Two crates' objects in one static library.
        assert!(!same(
            "a-1234abcd.11jd5sivzr8zd1erlutcj6h6o.131wxgi.rcgu.o",
            "b-5678cdef.11jd5sivzr8zd1erlutcj6h6o.131wxgi.rcgu.o",
        ));
    }

    #[test]
    fn archive_members_pair_by_unit() {
        let cgu = |n: u32| format!("a-1234abcd.a.ae7c48acefc6d09a-cgu.{n}.rcgu.o");
        let units = [cgu(0), cgu(1), cgu(2)];
        let units = units.each_ref().map(String::as_str);
        // Each numbered unit pairs with itself, not the crate's last unit.
        assert_eq!(match_units(units, units), [Some(0), Some(1), Some(2)]);
        // Renamed units pair; a unit that came pairs with nothing, and one
        // that went is left over.
        let old = |unit: &str| format!("a-1234abcd.{unit}.131wxgi.rcgu.o");
        let new = |unit: &str| format!("a-1234abcd.{unit}.0nu6zro.rcgu.o");
        let (x, y, w) = (
            "11jd5sivzr8zd1erlutcj6h6o",
            "eb94a6sgs1to7c4mxeyc1mynt",
            "57lz2kx52zylzgo1gfjr55wbh",
        );
        let (recorded, now) = ([old(x), old(y)], [new(w), new(y)]);
        assert_eq!(
            match_units(
                recorded.each_ref().map(String::as_str),
                now.each_ref().map(String::as_str)
            ),
            [None, Some(1)]
        );
        // Same-named members pair in order.
        assert_eq!(
            match_units(["a.o", "b.o", "a.o"], ["a.o", "a.o", "a.o"]),
            [Some(0), Some(2), None]
        );
    }
}
