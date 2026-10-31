//! GNU PE implicit INPUT/GROUP scripts. Binary inputs keep the normal loader.
use crate::inputs::InputMode;
use anyhow::{Context, Result, bail, ensure};
use bald_error::{ErrorKind, ResultExt as _};
use bald_input_load::{InputContext, mmap_input};
use std::path::{Path, PathBuf};

fn binary(data: &[u8]) -> bool {
    bald_coff::is_coff(data)
        || bald_coff_archive::is_archive(data)
        || bald_llvm_lto::is_bitcode(data)
        || bald_coff::is_resource(data)
        || data.starts_with(b"MZ")
}

pub fn expand<'a>(
    paths: &mut Vec<PathBuf>,
    datas: &mut Vec<&'a [u8]>,
    modes: &mut Vec<InputMode>,
    dirs: &[PathBuf],
    context: &InputContext<'a>,
) -> Result<Vec<bald_script_expr::Assign>> {
    if datas
        .iter()
        .zip(modes.iter())
        .all(|(data, mode)| mode.binary || binary(data))
    {
        return Ok(Vec::new());
    }
    let mut expansion = Expansion {
        context,
        assignments: Vec::new(),
        dirs: dirs.to_vec(),
        stack: Vec::new(),
        targets: Vec::new(),
        paths: Vec::new(),
        datas: Vec::new(),
        modes: Vec::new(),
    };
    for ((path, data), mode) in paths.drain(..).zip(datas.drain(..)).zip(modes.drain(..)) {
        expansion.file(path, data, mode)?;
    }
    *paths = expansion.paths;
    *datas = expansion.datas;
    *modes = expansion.modes;
    Ok(expansion.assignments)
}

struct Expansion<'c, 'a> {
    context: &'c InputContext<'a>,
    assignments: Vec<bald_script_expr::Assign>,
    dirs: Vec<PathBuf>,
    stack: Vec<PathBuf>,
    targets: Vec<u16>,
    paths: Vec<PathBuf>,
    datas: Vec<&'a [u8]>,
    modes: Vec<InputMode>,
}
impl<'a> Expansion<'_, 'a> {
    fn find(&self, name: &Path, parent: &Path) -> Result<PathBuf> {
        let names = if let Some(name) = name.to_str().and_then(|name| name.strip_prefix("-l:")) {
            vec![PathBuf::from(name)]
        } else if let Some(name) = name.to_str().and_then(|name| name.strip_prefix("-l")) {
            vec![
                PathBuf::from(format!("lib{name}.dll.a")),
                PathBuf::from(format!("{name}.dll.a")),
                PathBuf::from(format!("lib{name}.a")),
                PathBuf::from(format!("{name}.lib")),
                PathBuf::from(format!("lib{name}.lib")),
                PathBuf::from(format!("lib{name}.dll")),
                PathBuf::from(format!("{name}.dll")),
            ]
        } else {
            vec![name.to_path_buf()]
        };
        let library = name.to_str().is_some_and(|name| name.starts_with("-l"));
        let dirs = (!library)
            .then_some(Path::new("."))
            .into_iter()
            .chain(self.dirs.iter().map(PathBuf::as_path))
            .chain((!library).then_some(parent));
        for dir in dirs {
            for name in &names {
                let candidate = dir.join(name);
                if bald_input_probe::is_file(
                    self.context.cache_recorder(),
                    &self.context.resolve(&candidate),
                ) {
                    return Ok(candidate);
                }
            }
        }
        bail!("cannot find {} in linker script", name.display())
    }

    fn file(&mut self, path: PathBuf, data: &'a [u8], mode: InputMode) -> Result<()> {
        if mode.binary || binary(data) {
            if !mode.binary && bald_coff::is_coff(data) {
                let machine = bald_coff::CoffObject::parse("<script target>", data)?
                    .header
                    .machine;
                ensure!(
                    self.targets.iter().all(|target| *target == machine),
                    "{}: PE linker-script target does not match the input machine",
                    path.display()
                );
            }
            self.paths.push(path);
            self.datas.push(data);
            self.modes.push(mode);
            return Ok(());
        }
        ensure!(
            self.stack.len() < 128 && !self.stack.contains(&path),
            "recursive linker script input: {}",
            path.display()
        );
        let parent = path.parent().unwrap_or(Path::new(""));
        let load = |name: &Path| -> bald_error::Result<Vec<u8>> {
            let found = self.find(name, parent).with_kind(ErrorKind::Environment)?;
            mmap_input(self.context, &found)
                .map(|bytes| bytes.to_vec())
                .with_kind(ErrorKind::Environment)
        };
        let mut script = bald_input_script::parse(data, Some(&load))
            .with_context(|| format!("{}: invalid linker script", path.display()))?
            .with_context(|| format!("{}: unrecognized file type", path.display()))?;
        for target in &script.target_constraints {
            self.targets
                .push(bald_pe_input_policy::target_machine(target)?);
        }
        if let Some(arch) = &script.output_arch {
            self.targets
                .push(bald_pe_input_policy::target_machine(arch)?);
        }
        script.target_constraints.clear();
        script.output_formats.clear();
        let mut directives =
            bald_input_script::directives(&path.display().to_string(), &mut script)?;
        self.assignments.append(&mut directives.assignments);
        ensure!(
            !directives.has_directives(),
            "{}: PE implicit scripts support input lists and search directories",
            path.display()
        );
        self.dirs.extend(script.search_dirs);
        self.stack.push(path.clone());
        let base = bald_args_common::fresh_groups(
            script.inputs.iter().map(|i| i.group).max().unwrap_or(0),
        );
        for input in script.inputs {
            let found = self.find(&input.path, parent)?;
            let bytes = mmap_input(self.context, &found)?;
            self.file(
                found,
                bytes,
                InputMode {
                    binary: input.binary,
                    group: bald_args_common::script_entry_group(mode.group, base, input.group),
                    ..mode
                },
            )?;
        }
        self.stack.pop();
        Ok(())
    }
}
