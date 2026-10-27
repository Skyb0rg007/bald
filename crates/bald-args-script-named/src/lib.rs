//! Load exact script-named files using original native bytes, never display identities.
use anyhow::Result;
use bald_args_common::{Input, InputKind, NamedFilePosition};
use bald_args_values::fnv1a;
use bald_script_sections::{Command, SecCommand, Sections};
use std::path::{Path, PathBuf};
fn chroot<'p, P: AsRef<Path> + ?Sized>(
    root: Option<&Path>,
    path: &'p P,
) -> std::borrow::Cow<'p, Path> {
    bald_chroot::resolve(root, path.as_ref())
}
pub fn load(
    position: NamedFilePosition,
    sections: &mut Sections,
    inputs: &mut Vec<Input<'_>>,
    search: NamedFileSearch<'_>,
    aux_hash: &mut u64,
) -> Result<()> {
    let mut next = position.index;
    let mut found_elsewhere = Vec::new();
    for name in sections.named_files_bytes() {
        let found = inputs.iter().position(|input| match &input.kind {
            InputKind::File(path) => path.as_bytes() == name,
            InputKind::NativeFile(path) => path.as_os_str().as_encoded_bytes() == name,
            _ => false,
        });
        if let Some(found) = found {
            if found < next {
                continue;
            }
            if found != next {
                let input = inputs.remove(found);
                inputs.insert(next, input);
            }
        } else if found_elsewhere.iter().any(|(named, _)| named == name) {
            // Found by an earlier spec's search.
            continue;
        } else {
            let named_path = bald_script_text::native_path(name).map_err(anyhow::Error::msg)?;
            let found = std::iter::once(named_path.clone())
                .chain(search.lib_dirs.iter().map(|dir| {
                    bald_args_values::expand_sysroot_path(dir, search.sysroot).join(&named_path)
                }))
                .find(|path| chroot(search.root, path).is_file());
            let resolution = found
                .as_deref()
                .map_or(0, |path| fnv1a(path.as_os_str().as_encoded_bytes()) | 1);
            *aux_hash = aux_hash.rotate_left(11) ^ fnv1a(name) ^ resolution;
            let path = match found {
                Some(path) if path != named_path => {
                    let path = path.to_owned();
                    found_elsewhere.push((name.to_owned(), path.clone()));
                    path
                }
                _ => named_path,
            };
            inputs.insert(
                next,
                Input {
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
                },
            );
        }
        next += 1;
    }
    for (name, path) in found_elsewhere {
        retarget_named_file(sections, &name, path.as_os_str().as_encoded_bytes());
    }
    Ok(())
}

/// Where a script-named file not on the command line is searched for.
#[derive(Clone, Copy)]
pub struct NamedFileSearch<'a> {
    pub lib_dirs: &'a [PathBuf],
    pub sysroot: Option<&'a Path>,
    pub root: Option<&'a Path>,
}

/// ld's spec names the input statement it created for `name`, whichever
/// path the search opened it by; bald's selectors match the opened path.
fn retarget_named_file(sections: &mut Sections, name: &[u8], path: &[u8]) {
    let mut retarget = |spec: &mut bald_script_sections::InputSpec| {
        if spec.file.named_file_bytes() == Some(name) {
            spec.file.rename_named_file_bytes(path);
        }
    };
    sections.edit_commands(|commands| {
        for command in commands {
            match command {
                Command::Discard(specs) => specs.iter_mut().for_each(&mut retarget),
                Command::Output(output) => (output.body.iter_mut()).for_each(|item| {
                    if let SecCommand::Input(spec) = item {
                        retarget(spec);
                    }
                }),
                _ => {}
            }
        }
    });
}
