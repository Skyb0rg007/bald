//! Link-retained native and textual opening paths.
use bald_args_common::{Input, InputKind};
use bald_input_libsearch::Target;
use bald_input_load::InputContext;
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

/// The target `-l` libraries must suit: the first directly named ELF
/// file's. Searches without one take whatever they find.
pub fn library_target(input_context: &InputContext<'_>, inputs: &[Input<'_>]) -> Option<Target> {
    if !inputs
        .iter()
        .any(|input| matches!(input.kind, InputKind::Lib(_)))
    {
        return None;
    }
    inputs.iter().find_map(|input| {
        let path = match &input.kind {
            InputKind::File(path) => Path::new(&**path),
            InputKind::ScriptFile(file) if !file.producer => file.path.as_path(),
            _ => return None,
        };
        let mut head = [0u8; 20];
        let mut file = std::fs::File::open(input_context.resolve(path)).ok()?;
        std::io::Read::read_exact(&mut file, &mut head).ok()?;
        Target::of(&head)
    })
}
