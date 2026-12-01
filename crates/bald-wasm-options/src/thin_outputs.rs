use crate::{Options, names_stdout};
use anyhow::{Context, Result, ensure};
use bald_cache_path_policy::CachePaths;
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Default)]
pub struct ThinOutputs {
    pub inputs: Mutex<Vec<PathBuf>>,
    pub destinations: Mutex<Vec<PathBuf>>,
    pub cache: Option<PathBuf>,
    originals: Mutex<Vec<Original>>,
    committed: AtomicBool,
}

#[derive(Debug)]
struct Original {
    target: PathBuf,
    backup: Option<tempfile::TempPath>,
}

impl ThinOutputs {
    pub fn commit(&self) {
        self.committed.store(true, Ordering::Relaxed);
    }

    fn protect(&self, paths: Vec<PathBuf>) -> Result<()> {
        let mut originals = self.originals.lock().unwrap();
        for target in paths {
            let backup = match std::fs::symlink_metadata(&target) {
                Ok(metadata) => {
                    ensure!(metadata.is_file(), "ThinLTO output {} must be a regular file", target.display());
                    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
                    let backup =
                        tempfile::Builder::new().prefix(".bald-thinlto-").tempfile_in(parent)?.into_temp_path();
                    std::fs::rename(&target, &backup).with_context(|| format!("protecting {}", target.display()))?;
                    Some(backup)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error).with_context(|| format!("inspecting {}", target.display())),
            };
            originals.push(Original { target, backup });
        }
        Ok(())
    }
}

impl Drop for ThinOutputs {
    fn drop(&mut self) {
        let committed = *self.committed.get_mut();
        for Original { target, backup } in self.originals.get_mut().unwrap().drain(..).rev() {
            let installed = target.symlink_metadata().is_ok();
            if committed && installed {
                continue;
            }
            if let Some(backup) = backup {
                if let Err(error) = std::fs::rename(&backup, &target) {
                    eprintln!("bald: cannot restore {} from {}: {error}", target.display(), backup.display());
                    let _ = backup.keep();
                }
            } else if installed && let Err(error) = std::fs::remove_file(&target) {
                eprintln!("bald: cannot remove failed ThinLTO output {}: {error}", target.display());
            }
        }
    }
}

pub fn requested(options: &bald_llvm_lto_adapter::adapter::Options) -> bool {
    options.index_only || options.emit_indexes
}

pub fn report_paths<'a>(opts: &'a Options, default_trace: &'a Path) -> [Option<&'a Path>; 6] {
    [
        opts.map.as_deref().filter(|path| !names_stdout(path)),
        opts.why_extract.as_deref().filter(|path| !names_stdout(path)),
        opts.time_trace.as_deref().map(|path| if path.as_os_str().is_empty() { default_trace } else { path }),
        opts.reproduce.as_deref(),
        opts.dependency_file.as_deref(),
        opts.lto_object.as_deref(),
    ]
}

pub fn destination_key(path: &Path) -> Result<PathBuf> {
    if names_stdout(path) {
        return Ok("-".into());
    }
    if bald_special_output::is_special(path) {
        return Ok(std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned()));
    }
    bald_output_io::path_key(path)
}

pub fn contains_destination(keys: &[PathBuf], path: &Path) -> bool {
    keys.iter().any(|key| {
        key == path
            || (cfg!(any(windows, target_os = "macos"))
                && key.as_os_str().as_encoded_bytes().eq_ignore_ascii_case(path.as_os_str().as_encoded_bytes()))
    })
}

pub fn new(cache: Option<&Path>) -> Arc<ThinOutputs> {
    let mut outputs = ThinOutputs::default();
    outputs.cache = cache.map(Path::to_owned);
    Arc::new(outputs)
}

pub fn check_thin_outputs(opts: &Options, modules: &[Cow<'_, str>], skipped: &[String]) -> Result<()> {
    let Some(state) = &opts.thin_outputs else { return Ok(()) };
    let adapter = &opts.lto_adapter;
    let mut prefixes = adapter.prefix_replace.as_deref().unwrap_or("").split(';');
    let old_prefix = prefixes.next().unwrap_or("");
    let new_prefix = prefixes.next().unwrap_or("");
    let suffix = adapter.suffix_replace.as_deref().and_then(|s| s.split_once(';'));
    let mut paths = Vec::new();
    for (name, skipped) in
        modules.iter().map(|name| (name.as_ref(), false)).chain(skipped.iter().map(|name| (name.as_str(), true)))
    {
        let mut mapped = Cow::Borrowed(name);
        if !skipped
            && adapter.index_only
            && let Some((old, new)) = suffix
            && let Some(path) = bald_llvm_lto_types::replace_module_suffix(&mapped, old, new)
        {
            mapped = Cow::Owned(path);
        }
        if (adapter.index_only || skipped)
            && !old_prefix.is_empty()
            && let Some(tail) = mapped.strip_prefix(old_prefix)
        {
            mapped = Cow::Owned(format!("{new_prefix}{tail}"));
        }
        if skipped
            && let Some((old, new)) = suffix
            && let Some(tail) = mapped.strip_suffix(old)
        {
            mapped = Cow::Owned(format!("{tail}{new}"));
        }
        paths.push(PathBuf::from(format!("{mapped}.thinlto.bc")));
        if adapter.emit_imports {
            paths.push(PathBuf::from(format!("{mapped}.imports")));
        }
    }
    paths.extend(adapter.linked_objects.iter().filter(|path| !path.as_os_str().is_empty()).cloned());

    let default_trace = opts.output.with_extension("time-trace.json");
    let mut claimed = report_paths(opts, &default_trace)
        .into_iter()
        .flatten()
        .chain([opts.output.as_path()])
        .map(destination_key)
        .collect::<Result<Vec<_>>>()?;
    let cache = state.cache.as_ref().map_or_else(
        || CachePaths::explicit(&bald_env::cache(opts.cache.as_deref(), false)),
        |path| CachePaths::explicit(&bald_env::CacheMode::Path(path.clone())),
    );
    let first_thin = claimed.len();
    let mut identities =
        claimed.iter().filter_map(|key| bald_output_stage::entry_identity(key).ok()).collect::<Vec<_>>();
    for path in &paths {
        // LLVM creates missing index directories and writes to the resolved
        // file. Check both the directory entry and any existing file it names.
        let key = thin_destination_key(path)?;
        ensure!(
            !contains_destination(&claimed, &key),
            "output artifact path {} is used more than once (ThinLTO)",
            path.display()
        );
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            ensure!(metadata.is_file(), "ThinLTO output {} must be a regular file", path.display());
        }
        if let Ok(identity) = bald_output_stage::entry_identity(path) {
            ensure!(
                !identities.contains(&identity),
                "output artifact path {} aliases another output (ThinLTO)",
                path.display()
            );
            identities.push(identity);
        }
        if let Some(cache) = &cache {
            cache.check_declared(path)?;
        }
        claimed.push(key);
    }
    let inputs = state.inputs.lock().unwrap();
    let inputs = inputs.iter().chain(&opts.aux_files).chain(opts.lto_library.iter()).chain(opts.lto_backend.iter());
    check_inputs(&claimed[first_thin..], inputs.clone())?;
    let thin_identities: Vec<_> =
        paths.iter().filter_map(|path| bald_output_stage::entry_identity(path).ok()).collect();
    for input in inputs {
        if let Ok(path) = std::fs::canonicalize(input)
            && let Ok(identity) = bald_output_stage::entry_identity(&path)
        {
            ensure!(!thin_identities.contains(&identity), "output artifact would replace input {}", input.display());
        }
    }
    let mut destinations = state.destinations.lock().unwrap();
    let mut new_paths = Vec::new();
    for (key, path) in claimed.drain(first_thin..).zip(paths) {
        if !contains_destination(&destinations, &key) {
            destinations.push(key);
            new_paths.push(path);
        }
    }
    state.protect(new_paths)
}

fn thin_destination_key(path: &Path) -> Result<PathBuf> {
    if path.parent().is_none_or(|parent| parent.as_os_str().is_empty() || parent.exists()) {
        return destination_key(path);
    }
    let parent = thin_destination_key(path.parent().unwrap())?;
    Ok(match path.file_name() {
        Some(name) => parent.join(name),
        None => parent,
    })
}

pub fn check_inputs<'a>(keys: &[PathBuf], inputs: impl IntoIterator<Item = &'a PathBuf>) -> Result<()> {
    for input in inputs {
        ensure!(
            !std::fs::canonicalize(input).is_ok_and(|path| contains_destination(keys, &path))
                && !bald_output_io::path_key(input).is_ok_and(|path| contains_destination(keys, &path)),
            "output artifact would replace input {}",
            input.display()
        );
    }
    Ok(())
}
