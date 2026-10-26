//! Exact-name registrations for GNU explicit section file selectors.
use anyhow::Result;
use bald_args_common::{Input, InputKind, NamedFilePosition};
use bald_args_values::fnv1a;
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
pub struct Search<'a> {
    pub lib_dirs: &'a [PathBuf],
    pub sysroot: Option<&'a Path>,
    pub root: Option<&'a Path>,
}

/// Bind literals that share an INPUT registration before its search changes
/// the opened name. An unrelated alias of the same file stays independent.
pub fn bind_inputs(
    sections: Option<&mut Sections>,
    entries: &[bald_script_types::ScriptInput],
    search: Search<'_>,
) {
    let Some(sections) = sections else {
        return;
    };
    let names: BTreeSet<_> = sections.named_files_bytes().into_iter().collect();
    if names.is_empty() {
        return;
    }
    let mut paths = BTreeMap::new();
    for entry in entries {
        let name = entry.path.as_os_str().as_encoded_bytes();
        if names.contains(name) {
            let found = std::iter::once(entry.path.clone())
                .chain(search.lib_dirs.iter().map(|dir| {
                    bald_args_values::expand_sysroot_path(dir, search.sysroot).join(&entry.path)
                }))
                .find(|path| bald_chroot::resolve(search.root, path).is_file());
            if let Some(path) = found {
                paths.insert(name.to_vec(), path.as_os_str().as_encoded_bytes().to_vec());
            }
        }
    }
    retarget_sections(sections, &paths);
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
            _ => continue,
        };
        index.entry(name).or_insert(at);
    }
    let mut seen = BTreeSet::new();
    let mut selected = Vec::new();
    let mut added = Vec::new();
    let mut retarget = BTreeMap::new();
    for name in names {
        if !seen.insert(name) {
            continue;
        }
        if let Some(&at) = index.get(name) {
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
        if path != named {
            retarget.insert(name.to_vec(), path.as_os_str().as_encoded_bytes().to_vec());
        }
        selected.push(inputs.len() + added.len());
        added.push(Input {
            kind: match path.into_os_string().into_string() {
                Ok(path) => InputKind::File(path.into()),
                Err(path) => InputKind::NativeFile(path.into()),
            },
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
    retarget_sections(sections, &retarget);
    Ok(())
}

fn retarget_sections(sections: &mut Sections, paths: &BTreeMap<Vec<u8>, Vec<u8>>) {
    for command in &mut sections.commands {
        let mut rename = |spec: &mut bald_script_sections::InputSpec| {
            if let Some(path) = spec
                .file
                .named_file_bytes()
                .and_then(|name| paths.get(name))
            {
                spec.file.rename_named_file_bytes(path);
            }
        };
        match command {
            Command::Discard(specs) => specs.iter_mut().for_each(&mut rename),
            Command::Output(output) => output.body.iter_mut().for_each(|item| {
                if let SecCommand::Input(spec) = item {
                    rename(spec);
                }
            }),
            _ => {}
        }
    }
}
