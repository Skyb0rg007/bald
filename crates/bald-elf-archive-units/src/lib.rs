//! An archive member's cached key across rebuilds: rustc renames every
//! codegen unit of a rebuilt rlib, so a member is its unit.

use bald_input_cache_format::Loaded;
use rustc_hash::FxHashMap;

/// The cached keys of an archive's members, which rustc renames on every
/// rebuild: a member is its codegen unit.
pub struct RecordedKeys<'a, 'b> {
    loaded: &'b Loaded<'a>,
    archive: &'b str,
    units: std::cell::OnceCell<FxHashMap<String, Option<String>>>,
}

impl<'a, 'b> RecordedKeys<'a, 'b> {
    pub fn new(loaded: &'b Loaded<'a>, archive: &'b str) -> Self {
        Self {
            loaded,
            archive,
            units: std::cell::OnceCell::new(),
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
