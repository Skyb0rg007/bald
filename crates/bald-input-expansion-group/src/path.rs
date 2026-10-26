//! Link-retained native and textual opening paths.
use bald_input_storage::LinkStorage;
use std::path::{Path, PathBuf};
#[derive(Clone, Copy)]
pub enum FilePath<'a> {
    Text(&'a str),
    Native(&'a Path),
}
impl<'a> FilePath<'a> {
    pub fn as_path(self) -> &'a Path {
        match self {
            Self::Text(path) => Path::new(path),
            Self::Native(path) => path,
        }
    }
    pub fn name(self, storage: &'a LinkStorage) -> &'a str {
        match self {
            Self::Text(path) => path,
            Self::Native(path) => storage.retain(format!("{path:?}")).as_str(),
        }
    }
    pub fn native(self) -> bool {
        matches!(self, Self::Native(_))
    }
}
pub fn retain_file_path(storage: &LinkStorage, path: PathBuf) -> FilePath<'_> {
    match path.into_os_string().into_string() {
        Ok(path) => FilePath::Text(storage.retain(path).as_str()),
        Err(path) => FilePath::Native(storage.retain(PathBuf::from(path)).as_path()),
    }
}
