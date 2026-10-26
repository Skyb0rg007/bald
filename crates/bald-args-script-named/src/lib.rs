//! Load and retarget exact script-named files without decoding native bytes lossily.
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
/// ld loads the inputs in its statement walk's order: a `-T` script ahead
/// of some inputs (`position` of them) loads the files its specs name
/// before them. A named file the command line does not give at all is
/// loaded there too, found as ld finds it: as named, then in each library
/// directory (the spec then selects the file by the path found). Which
/// candidate the search found, if any, folds into `aux_hash`: creating or
/// removing a file earlier on that path changes the link, so the relink
/// cache must not reuse the old output. A name found nowhere is loaded as
/// named, so the link fails on it as ld's does.
pub fn load(
    position: NamedFilePosition,
    sections: &mut Sections,
    inputs: &mut Vec<Input<'_>>,
    search: NamedFileSearch<'_>,
    aux_hash: &mut u64,
) {
    let mut next = position.index;
    let mut found_elsewhere = Vec::new();
    for name in sections.named_files() {
        let found = inputs.iter().position(|input| match &input.kind {
            InputKind::File(path) => path.as_ref() == name.as_ref(),
            InputKind::NativeFile(path) => {
                path.as_os_str().as_encoded_bytes() == bald_input_file_name::decode(&name).as_ref()
            }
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
        } else if found_elsewhere
            .iter()
            .any(|(named, _)| named == name.as_ref())
        {
            // Found by an earlier spec's search.
            continue;
        } else {
            let found = std::iter::once(bald_input_file_name::path(&name).into_owned())
                .chain(search.lib_dirs.iter().map(|dir| {
                    bald_args_values::expand_sysroot_path(dir, search.sysroot)
                        .join(bald_input_file_name::path(&name))
                }))
                .find(|path| chroot(search.root, path).is_file());
            let resolution = found
                .as_deref()
                .map_or(0, |path| fnv1a(path.as_os_str().as_encoded_bytes()) | 1);
            *aux_hash = aux_hash.rotate_left(11) ^ fnv1a(name.as_bytes()) ^ resolution;
            let path = match found {
                Some(path) if path != bald_input_file_name::path(&name).as_ref() => {
                    let path = bald_input_file_name::encode(path.as_os_str().as_encoded_bytes())
                        .into_owned();
                    found_elsewhere.push((name.to_string(), path.clone()));
                    path
                }
                _ => name.to_string(),
            };
            inputs.insert(
                next,
                Input {
                    kind: match bald_input_file_name::path(&path)
                        .into_owned()
                        .into_os_string()
                        .into_string()
                    {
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
        retarget_named_file(sections, &name, &path);
    }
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
fn retarget_named_file(sections: &mut Sections, name: &str, path: &str) {
    let mut retarget = |spec: &mut bald_script_sections::InputSpec| {
        if spec.file.named_identity().as_deref() == Some(name) {
            spec.file.rename_named_file(path);
        }
    };
    for command in &mut sections.commands {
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
}
