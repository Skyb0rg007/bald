//! Frozen a375c7d183 literal-registration implementation for differential testing.
//! Exact-name registrations for GNU explicit section file selectors.
use anyhow::Result;
use bald_args_common::{Input, InputKind, NamedFilePosition, ScriptFile};
use bald_args_values::fnv1a;
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
pub struct Search<'a> {
    pub lib_dirs: &'a [PathBuf],
    pub sysroot: Option<&'a Path>,
    pub root: Option<&'a Path>,
}

/// Resolve each unique literal once and splice its first registration at the
/// script position. Index before moving inputs, avoiding repeated argv scans
/// and vector shifts for large literal-selector scripts.
pub fn load_first<'arg>(
    position: NamedFilePosition,
    sections: &mut Sections,
    inputs: &mut Vec<Input<'arg>>,
    search: Search<'_>,
    aux_hash: &mut u64,
) -> Result<()> {
    let names = sections.named_files_bytes();
    if names.is_empty() {
        return Ok(());
    }
    let mut index = FxHashMap::default();
    for (at, input) in inputs.iter().enumerate() {
        let name = match &input.kind {
            InputKind::File(path) => path.as_bytes(),
            InputKind::NativeFile(path) => path.as_os_str().as_encoded_bytes(),
            InputKind::ScriptFile(file) => file.registration.as_os_str().as_encoded_bytes(),
            InputKind::Lib(_) | InputKind::Framework(_) => continue,
        };
        index.entry(name).or_insert(at);
    }
    let mut seen = BTreeSet::new();
    let mut selected = Vec::new();
    let mut added = Vec::new();
    let mut marked = Vec::new();
    for name in names {
        if !seen.insert(name) {
            continue;
        }
        if let Some(&at) = index.get(name) {
            marked.push(at);
            if at >= position.index {
                selected.push(at);
            }
            continue;
        }
        let named = bald_script_text::native_path(name).map_err(anyhow::Error::msg)?;
        let found =
            std::iter::once(named.clone())
                .chain(search.lib_dirs.iter().map(|dir| {
                    bald_args_values::expand_sysroot_path(dir, search.sysroot).join(&named)
                }))
                .find(|path| bald_chroot::resolve(search.root, path).is_file());
        let resolution = found
            .as_deref()
            .map_or(0, |path| fnv1a(path.as_os_str().as_encoded_bytes()) | 1);
        *aux_hash = aux_hash.rotate_left(11) ^ fnv1a(name) ^ resolution;
        let path = found.unwrap_or_else(|| named.clone());
        selected.push(inputs.len() + added.len());
        added.push(Input {
            kind: InputKind::ScriptFile(Box::new(ScriptFile {
                path,
                registration: named,
                producer: true,
                literal: true,
            })),
            direct: false,
            script_applied: false,
            as_needed: position.as_needed,
            copy_needed: false,
            whole_archive: position.whole_archive,
            lazy: position.lazy,
            binary: position.binary,
            link_static: position.link_static,
            weak: false,
            group: 0,
        });
    }
    drop(index);
    for at in marked {
        let kind = std::mem::replace(&mut inputs[at].kind, InputKind::NativeFile(PathBuf::new()));
        inputs[at].kind = match kind {
            InputKind::ScriptFile(mut file) => {
                file.literal = true;
                InputKind::ScriptFile(file)
            }
            InputKind::File(path) => marked_file(PathBuf::from(path.into_owned())),
            InputKind::NativeFile(path) => marked_file(path),
            InputKind::Lib(_) | InputKind::Framework(_) => unreachable!(),
        };
    }
    let original = inputs.len();
    let mut slots: Vec<_> = std::mem::take(inputs)
        .into_iter()
        .chain(added)
        .map(Some)
        .collect();
    inputs.reserve(slots.len());
    for slot in &mut slots[..position.index] {
        inputs.push(slot.take().unwrap());
    }
    for at in selected {
        inputs.push(slots[at].take().unwrap());
    }
    inputs.extend(
        slots[position.index..original]
            .iter_mut()
            .filter_map(Option::take),
    );
    Ok(())
}

fn marked_file(path: PathBuf) -> InputKind<'static> {
    InputKind::ScriptFile(Box::new(ScriptFile {
        registration: path.clone(),
        path,
        producer: false,
        literal: true,
    }))
}
