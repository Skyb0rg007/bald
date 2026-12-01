//! Cold storage for the files produced by one --save-temps link.
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug)]
pub struct Saved {
    directory: tempfile::TempDir,
    output: PathBuf,
    target: PathBuf,
    modules: Mutex<Vec<(PathBuf, PathBuf)>>,
    rounds: Mutex<Vec<PathBuf>>,
}

impl Saved {
    pub fn new(output: &Path) -> Result<Self> {
        let directory = tempfile::Builder::new().prefix("bald-wasm-lto-").tempdir()?;
        let staged = directory.path().join(output.file_name().unwrap_or_default());
        Ok(Self {
            directory,
            output: staged,
            target: output.to_owned(),
            modules: Mutex::new(Vec::new()),
            rounds: Mutex::new(Vec::new()),
        })
    }

    /// LLVM names ThinLTO stages from the input module, rather than the output
    /// prefix. Give each selected module a private directory as well.
    pub fn begin(&self, names: &[std::borrow::Cow<'_, str>]) -> Result<PathBuf> {
        let mut rounds = self.rounds.lock().unwrap();
        let parent = self.directory.path().join("rounds").join(rounds.len().to_string());
        std::fs::create_dir_all(&parent)?;
        let output = parent.join(self.output.file_name().unwrap());
        let mut modules = self.modules.lock().unwrap();
        for (index, name) in names.iter().enumerate() {
            let target = Path::new(name.as_ref());
            let parent = parent.join("modules").join(index.to_string());
            std::fs::create_dir_all(&parent)?;
            modules.push((parent.join(target.file_name().unwrap_or_default()), target.to_owned()));
        }
        rounds.push(output.clone());
        Ok(output)
    }

    fn files(&self) -> Result<Vec<(PathBuf, PathBuf)>> {
        let mut files = BTreeMap::new();
        let rounds = self.rounds.lock().unwrap();
        for output in std::iter::once(&self.output).chain(rounds.iter()) {
            let prefix = output.file_name().context("missing saved LTO prefix")?.to_string_lossy();
            for entry in std::fs::read_dir(output.parent().unwrap())? {
                let entry = entry?;
                let name = entry.file_name();
                if let Some(suffix) = name.to_str().and_then(|name| name.strip_prefix(prefix.as_ref()))
                    && suffix.starts_with('.')
                    && entry.file_type()?.is_file()
                {
                    let mut target = self.target.as_os_str().to_owned();
                    target.push(suffix);
                    files.insert(PathBuf::from(target), entry.path());
                }
            }
        }
        for (source, target) in self.modules.lock().unwrap().iter() {
            let parent = target.parent().unwrap_or(Path::new(""));
            for entry in std::fs::read_dir(source.parent().unwrap())? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    files.insert(parent.join(entry.file_name()), entry.path());
                }
            }
        }
        // The replacement machinery prepares every destination first, and
        // restores old files if an installation fails partway through.
        Ok(files.into_iter().map(|(target, source)| (source, target)).collect())
    }

    pub fn publish(
        &self,
        image: Option<(&Path, &Path)>,
        check: impl FnOnce(&[(PathBuf, PathBuf)]) -> Result<()>,
    ) -> Result<()> {
        let mut files = self.files()?;
        check(&files)?;
        if let Some((source, target)) = image {
            files.push((source.to_owned(), target.to_owned()));
        }
        if files.is_empty() {
            return Ok(());
        }
        bald_lto_assembly::Publication { directory: self.directory.path().to_owned(), files, sidecars: None }.publish()
    }
}

#[cfg(test)]
mod tests {
    use super::Saved;

    #[test]
    fn abandoned_stages_preserve_existing_targets() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("out.wasm");
        let native = directory.path().join("out.wasm.lto.o");
        std::fs::write(&output, b"old image").unwrap();
        std::fs::write(&native, b"old object").unwrap();
        let private = {
            let saved = Saved::new(&output).unwrap();
            std::fs::write(saved.output.with_file_name("out.wasm.lto.o"), b"new object").unwrap();
            saved.directory.path().to_owned()
        };
        assert!(!private.exists());
        assert_eq!(std::fs::read(&output).unwrap(), b"old image");
        assert_eq!(std::fs::read(&native).unwrap(), b"old object");
    }

    #[test]
    fn rejected_side_output_preserves_image_and_other_stages() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("out.wasm");
        let native = directory.path().join("out.wasm.lto.o");
        std::fs::write(&output, b"old image").unwrap();
        std::fs::write(&native, b"old object").unwrap();
        std::fs::create_dir(directory.path().join("out.wasm.0.0.preopt.bc")).unwrap();
        let saved = Saved::new(&output).unwrap();
        std::fs::write(saved.output.with_file_name("out.wasm.lto.o"), b"new object").unwrap();
        std::fs::write(saved.output.with_file_name("out.wasm.0.0.preopt.bc"), b"new bitcode").unwrap();
        let image = saved.directory.path().join("image");
        std::fs::write(&image, b"new image").unwrap();
        assert!(saved.publish(Some((&image, &output)), |_| Ok(())).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"old image");
        assert_eq!(std::fs::read(&native).unwrap(), b"old object");
    }

    #[test]
    fn later_rounds_keep_their_own_module_indices() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("out.wasm");
        let first = directory.path().join("first.o").to_str().unwrap().to_owned();
        let second = directory.path().join("second.o").to_str().unwrap().to_owned();
        let saved = Saved::new(&output).unwrap();
        let round = saved.begin(&[first.into(), second.clone().into()]).unwrap();
        std::fs::write(round.parent().unwrap().join("modules/1/out.wasm.lto.second.o"), b"first round").unwrap();
        let round = saved.begin(&[second.into()]).unwrap();
        std::fs::write(round.parent().unwrap().join("modules/0/out.wasm.lto.second.o"), b"second round").unwrap();
        saved.publish(None, |_| Ok(())).unwrap();
        assert_eq!(std::fs::read(directory.path().join("out.wasm.lto.second.o")).unwrap(), b"second round");
        assert!(!directory.path().join("out.wasm.lto.first.o").exists());
    }
}
