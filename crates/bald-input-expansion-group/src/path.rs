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
            Self::Native(path) => storage
                .retain(
                    bald_input_file_name::encode(path.as_os_str().as_encoded_bytes()).into_owned(),
                )
                .as_str(),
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

/// A final ordinary object guarantees that deferred roots move past its rank.
/// Probe only on the cold, history-free script path; unknown files fall back.
pub fn trailing_object_floor(
    context: &InputContext<'_>,
    trailing: Option<(&Input<'_>, u32)>,
    position: usize,
) -> Option<u32> {
    let (input, rank) = trailing?;
    let path = match &input.kind {
        InputKind::File(path) => Path::new(&**path),
        InputKind::NativeFile(path) => path,
        InputKind::ScriptFile(file) if !file.producer => &file.path,
        InputKind::ScriptFile(_) | InputKind::Lib(_) | InputKind::Framework(_) => return None,
    };
    let mapped = context.remap_path_at(path, position);
    let mut file = std::fs::File::open(context.resolve(&mapped)).ok()?;
    let mut header = [0; 20];
    std::io::Read::read_exact(&mut file, &mut header).ok()?;
    let kind = match header[5] {
        1 => u16::from_le_bytes([header[16], header[17]]),
        2 => u16::from_be_bytes([header[16], header[17]]),
        _ => return None,
    };
    if header[..4] == *b"\x7fELF" && kind == 1 {
        rank.checked_add(2)
    } else {
        None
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
    inputs.iter().enumerate().find_map(|(position, input)| {
        let path = match &input.kind {
            InputKind::File(path) => Path::new(&**path),
            InputKind::NativeFile(path) => path,
            InputKind::ScriptFile(file) if !file.producer => file.path.as_path(),
            InputKind::ScriptFile(_) | InputKind::Lib(_) | InputKind::Framework(_) => return None,
        };
        let mut head = [0u8; 20];
        let mapped = input_context.remap_path_at(path, position);
        let mut file = std::fs::File::open(input_context.resolve(&mapped)).ok()?;
        std::io::Read::read_exact(&mut file, &mut head).ok()?;
        Target::of(&head)
    })
}

/// Searched DSOs without DT_SONAME retain the library basename in DT_NEEDED.
pub fn searched_library<'link>(
    storage: &'link LinkStorage,
    name: &str,
    resolved: PathBuf,
) -> (FilePath<'link>, Option<&'link str>) {
    let identity = name.strip_prefix(':').map_or_else(
        || {
            resolved
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| resolved.to_string_lossy().into_owned())
        },
        str::to_string,
    );
    (
        retain_file_path(storage, resolved),
        Some(storage.retain(identity).as_str()),
    )
}
