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
) -> Result<()> {
    if datas.iter().all(|data| binary(data)) {
        return Ok(());
    }
    let mut expansion = Expansion {
        context,
        dirs: dirs.to_vec(),
        stack: Vec::new(),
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
    Ok(())
}

struct Expansion<'c, 'a> {
    context: &'c InputContext<'a>,
    dirs: Vec<PathBuf>,
    stack: Vec<PathBuf>,
    paths: Vec<PathBuf>,
    datas: Vec<&'a [u8]>,
    modes: Vec<InputMode>,
}
impl<'a> Expansion<'_, 'a> {
    fn find(&self, name: &str, parent: &Path) -> Result<PathBuf> {
        let names = if let Some(name) = name.strip_prefix("-l:") {
            vec![name.to_owned()]
        } else if let Some(name) = name.strip_prefix("-l") {
            vec![
                format!("lib{name}.dll.a"),
                format!("{name}.dll.a"),
                format!("lib{name}.a"),
                format!("{name}.lib"),
                format!("lib{name}.lib"),
                format!("lib{name}.dll"),
                format!("{name}.dll"),
            ]
        } else {
            vec![name.to_owned()]
        };
        let library = name.starts_with("-l");
        let dirs = (!library)
            .then_some(Path::new(""))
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
        bail!("cannot find {name} in linker script")
    }

    fn file(&mut self, path: PathBuf, data: &'a [u8], mode: InputMode) -> Result<()> {
        if binary(data) {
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
        let load = |name: &str| -> bald_error::Result<String> {
            let found = self.find(name, parent).with_kind(ErrorKind::Environment)?;
            mmap_input(self.context, &found)
                .and_then(|bytes| Ok(bald_script_text::decode(bytes.to_vec())?))
                .with_kind(ErrorKind::Environment)
        };
        let mut script = bald_input_script::parse(data, Some(&load))
            .with_context(|| format!("{}: invalid linker script", path.display()))?
            .with_context(|| format!("{}: unrecognized file type", path.display()))?;
        let directives = bald_input_script::directives(&path.display().to_string(), &mut script)?;
        ensure!(
            !directives.has_directives(),
            "{}: PE implicit scripts support input lists and search directories",
            path.display()
        );
        self.dirs
            .extend(script.search_dirs.into_iter().map(PathBuf::from));
        self.stack.push(path.clone());
        for input in script.inputs {
            ensure!(
                !input.binary,
                "{}: TARGET(binary) is not supported in PE scripts",
                path.display()
            );
            let found = self.find(&input.path, parent)?;
            let bytes = mmap_input(self.context, &found)?;
            self.file(found, bytes, mode)?;
        }
        self.stack.pop();
        Ok(())
    }
}
