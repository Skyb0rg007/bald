//! Cold recovery for explicit LLD scripts that read an earlier input's MEMORY.
use bald_args_common::{Input, InputKind};
use bald_script_types::memory::Memory;
use std::path::{Path, PathBuf};

pub fn before(
    inputs: &[Input<'_>],
    root: Option<&Path>,
    seed: Option<&Memory>,
    pages: (Option<u64>, Option<u64>),
    load: Option<&bald_script_types::IncludeLoader<'_>>,
    remap: crate::opening::Remap<'_>,
) -> (Option<Memory>, Vec<(PathBuf, Vec<u8>)>) {
    let mut memory = seed.cloned();
    let mut files = Vec::new();
    for input in inputs
        .iter()
        .filter(|input| !input.script_applied && !input.binary)
    {
        let path = match &input.kind {
            InputKind::File(path) => PathBuf::from(path.as_ref()),
            InputKind::NativeFile(path) => path.clone(),
            InputKind::ScriptFile(file) => file.path.clone(),
            InputKind::Lib(_) | InputKind::Framework(_) => continue,
        };
        let path = remap.and_then(|r| r(&path, usize::MAX)).unwrap_or(path);
        let Ok(bytes) = std::fs::read(bald_chroot::resolve(root, &path)) else {
            continue;
        };
        if bytes.starts_with(b"\x7fELF") || bytes.starts_with(b"!<") || bytes.contains(&0) {
            continue;
        }
        files.push((path, bytes));
        let bytes = &files.last().unwrap().1;
        // Normal loading still diagnoses invalid scripts, in input order.
        if let Ok(Some(script)) =
            bald_input_script::parse_with_memory(bytes, load, true, pages, memory.as_ref())
            && let Some(sections) = script.sections
        {
            memory.get_or_insert_default().observe(&sections);
        }
    }
    (memory, files)
}
