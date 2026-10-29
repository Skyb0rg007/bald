//! Link-retained native and textual opening paths.
use bald_args_common::{Input, InputKind};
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

/// Report a retained remap once when its resolved opening bypasses the loader lookup.
#[inline]
#[expect(clippy::ptr_arg, reason = "Only owned remaps produce this diagnostic")]
pub fn note_remap(context: &InputContext<'_>, path: &Path, mapped: &std::borrow::Cow<'_, Path>) {
    if context.verbose()
        && let std::borrow::Cow::Owned(to) = mapped
    {
        eprintln!("bald: remapping {} to {}", path.display(), to.display());
    }
}

/// Resolve GNU opening names once while retaining their separate logical identity.
#[inline]
pub fn opening_path<'a>(
    context: &InputContext<'_>,
    path: &'a Path,
    already_remapped: bool,
    position: usize,
) -> Option<std::borrow::Cow<'a, Path>> {
    use std::borrow::Cow;
    let mapped = if !context.lld() && !already_remapped {
        context.remap_path_at(path, position)
    } else {
        Cow::Borrowed(path)
    };
    if !context.lld()
        && ((already_remapped && path.as_os_str().is_empty())
            || matches!(&mapped, Cow::Owned(to) if to == Path::new("NUL")))
    {
        None
    } else {
        Some(mapped)
    }
}
