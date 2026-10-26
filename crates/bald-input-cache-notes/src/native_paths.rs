//! Cold native source paths keyed by parsed source identity and diagnostic name.
use rustc_hash::FxHashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

type PathsBySource = FxHashMap<usize, Vec<(String, PathBuf)>>;

/// Ordinary UTF-8 links leave the table uninitialized and allocate nothing.
#[derive(Default)]
pub struct Registry(OnceLock<Mutex<PathsBySource>>);
impl Registry {
    pub fn note(&self, identity: usize, name: &str, path: &Path) {
        let mut paths = self
            .0
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entries = paths.entry(identity).or_default();
        if !entries.iter().any(|(old, _)| old == name) {
            entries.push((name.to_owned(), path.to_owned()));
        }
    }
    pub fn get(&self, identity: usize, name: &str) -> Option<PathBuf> {
        let paths = self.0.get()?.lock().unwrap_or_else(|e| e.into_inner());
        paths
            .get(&identity)?
            .iter()
            .find(|(old, _)| old == name)
            .map(|(_, path)| path.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::Registry;
    use std::path::Path;
    #[test]
    fn diagnostic_name_collisions_do_not_alias_distinct_sources() {
        let registry = Registry::default();
        assert!(registry.get(1, "same").is_none());
        registry.note(1, "same", Path::new("first"));
        registry.note(2, "same", Path::new("second"));
        assert_eq!(registry.get(1, "same").as_deref(), Some(Path::new("first")));
        assert_eq!(
            registry.get(2, "same").as_deref(),
            Some(Path::new("second"))
        );
    }
}
