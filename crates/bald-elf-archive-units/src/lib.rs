//! An archive member's cached key across rebuilds: rustc renames every
//! codegen unit of a rebuilt rlib, so a member is its unit.

use bald_input_cache_format::Loaded;
use rustc_hash::FxHashMap;

/// The cached keys of an archive's members, which rustc renames on every
/// rebuild: a member is its codegen unit.
pub struct RecordedKeys<'a, 'b> {
    loaded: &'b Loaded<'a>,
    archive: &'b str,
    units: std::sync::OnceLock<FxHashMap<String, Option<String>>>,
}

impl<'a, 'b> RecordedKeys<'a, 'b> {
    pub fn new(loaded: &'b Loaded<'a>, archive: &'b str) -> Self {
        Self {
            loaded,
            archive,
            units: std::sync::OnceLock::new(),
        }
    }

    /// The cached key of member key `key` (`archive(member)`), if the cache
    /// recorded that member under this or an earlier session's name.
    pub fn get(&self, key: &str) -> Option<String> {
        if self.loaded.index.contains_key(key.as_bytes()) {
            return Some(key.to_owned());
        }
        let units = (self.units).get_or_init(|| recorded_units(self.loaded, self.archive));
        units.get(&*unit_key(key))?.clone()
    }
}

/// `key` (`archive(member)`) with its member's codegen unit name.
fn unit_key(key: &str) -> std::borrow::Cow<'_, str> {
    match key.strip_suffix(')') {
        Some(head) => match bald_rustc_unit_name::unit_name(head) {
            std::borrow::Cow::Owned(unit) => format!("{unit})").into(),
            std::borrow::Cow::Borrowed(_) => key.into(),
        },
        None => key.into(),
    }
}

/// The recorded member keys of `archive` by unit key; `None` where two
/// recorded members share a unit.
fn recorded_units(loaded: &Loaded<'_>, archive: &str) -> FxHashMap<String, Option<String>> {
    let mut units = FxHashMap::default();
    for key in loaded.index.keys() {
        let Some(key) = std::str::from_utf8(key).ok().filter(|key| {
            key.strip_prefix(archive)
                .is_some_and(|rest| rest.starts_with('(') && rest.ends_with(')'))
        }) else {
            continue;
        };
        units
            .entry(unit_key(key).into_owned())
            .and_modify(|seen| *seen = None)
            .or_insert_with(|| Some(key.to_owned()));
    }
    units
}

/// Every archive's recorded member keys by unit key, read in one pass over
/// the cache's index: for looking up the members of many archives.
pub struct AllRecordedKeys<'a, 'b> {
    loaded: &'b Loaded<'a>,
    units: FxHashMap<&'b str, FxHashMap<String, Option<String>>>,
    /// Member lookup needs no archive-prefix index.
    paths: std::sync::OnceLock<Vec<(usize, &'b str)>>,
}

impl<'a, 'b> AllRecordedKeys<'a, 'b> {
    pub fn new(loaded: &'b Loaded<'a>) -> Self {
        let mut units: FxHashMap<&'b str, FxHashMap<String, Option<String>>> = FxHashMap::default();
        for key in loaded.index.keys() {
            let Some(key) = std::str::from_utf8(key).ok() else {
                continue;
            };
            let Some((archive, _)) = key.strip_suffix(')').and_then(|k| k.rsplit_once('(')) else {
                continue;
            };
            units
                .entry(archive)
                .or_default()
                .entry(unit_key(key).into_owned())
                .and_modify(|seen| *seen = None)
                .or_insert_with(|| Some(key.to_owned()));
        }
        Self {
            loaded,
            units,
            paths: std::sync::OnceLock::new(),
        }
    }

    /// All keys beginning with `archive(`, in their original cache order.
    /// Keep ambiguous units and literal parentheses, as a full index scan does.
    pub fn in_archive(&self, archive: &str) -> Vec<&'b str> {
        let paths = self.paths.get_or_init(|| {
            let mut paths = Vec::with_capacity(self.loaded.index.len());
            for (order, key) in self.loaded.index.keys().enumerate() {
                if let Ok(key) = std::str::from_utf8(key) {
                    paths.push((order, key));
                }
            }
            paths.sort_unstable_by_key(|&(_, key)| key);
            paths
        });
        archive_keys(paths, archive)
    }

    /// As [`RecordedKeys::get`], for a member key `archive(member)`.
    pub fn get(&self, key: &str) -> Option<String> {
        if self.loaded.index.contains_key(key.as_bytes()) {
            return Some(key.to_owned());
        }
        let (archive, _) = key.strip_suffix(')')?.rsplit_once('(')?;
        self.units.get(archive)?.get(&*unit_key(key))?.clone()
    }
}

fn archive_keys<'a>(paths: &[(usize, &'a str)], archive: &str) -> Vec<&'a str> {
    let prefix = format!("{archive}(");
    let at = paths.partition_point(|&(_, key)| key < prefix.as_str());
    let mut found: Vec<_> = paths[at..]
        .iter()
        .take_while(|&&(_, key)| key.starts_with(&prefix))
        .copied()
        .collect();
    found.sort_unstable_by_key(|&(order, _)| order);
    found.into_iter().map(|(_, key)| key).collect()
}

#[test]
fn archive_prefix_queries_preserve_cache_order_and_literal_names() {
    let original = [
        "lib.a(z.o)",
        "lib.a(a.o)",
        "lib.a(a(extra).o)",
        "lib.a-extra(x.o)",
        "lib(a).a(z.o)",
        "lib.a(unterminated",
        "lib.a(a.o)",
        "lib.a",
    ];
    let mut paths: Vec<_> = original.iter().copied().enumerate().collect();
    paths.sort_unstable_by_key(|&(_, key)| key);
    assert_eq!(
        archive_keys(&paths, "lib.a"),
        vec![
            original[0],
            original[1],
            original[2],
            original[5],
            original[6]
        ]
    );
    assert_eq!(archive_keys(&paths, "lib(a).a"), vec![original[4]]);
    assert!(archive_keys(&paths, "absent.a").is_empty());
}
