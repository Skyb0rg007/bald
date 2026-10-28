//! Active implicit-script identities, separate from reusable scripts or siblings.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use rustc_hash::FxHashSet;
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};

#[derive(Default)]
pub struct Active(Mutex<FxHashSet<PathBuf>>);

impl Active {
    pub fn enter(&self, path: &Path) -> Result<Guard<'_>> {
        let path = path
            .canonicalize()
            .with_context(|| format!("opening script {}", path.display()))?;
        ensure!(
            self.0.lock().unwrap().insert(path.clone()),
            "implicit linker script cycle at {}",
            path.display()
        );
        Ok(Guard { active: self, path })
    }
}

pub struct Guard<'a> {
    active: &'a Active,
    path: PathBuf,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.active.0.lock().unwrap().remove(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::Active;
    #[test]
    fn an_active_file_is_a_cycle_but_a_later_sibling_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("script");
        std::fs::write(&path, b"INPUT(x)").unwrap();
        let active = Active::default();
        let guard = active.enter(&path).unwrap();
        assert!(active.enter(&dir.path().join("./script")).is_err());
        drop(guard);
        assert!(active.enter(&path).is_ok());
    }
}
