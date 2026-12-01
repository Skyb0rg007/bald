use anyhow::{Context, Result, bail};
use bald_error::implementation::{io_context as io_lit, io_context_message as io_msg};
use bald_output_stage::staging::Staging;
#[cfg(windows)]
use memmap2::MmapMut;
use std::fs::OpenOptions;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

struct TrackedOutput {
    path: PathBuf,
    key: PathBuf,
    identity: bald_output_stage::FileIdentity,
    location: Location,
}

/// Where a tracked output's bytes are. Rollback removes the file at the
/// working path while staged, and the file at `path` otherwise.
enum Location {
    /// Written at `path` itself.
    InPlace,
    /// Written at the working file until `publish` renames it to `path`.
    Staged { working: PathBuf },
    /// Renamed from its working file to `path` by `publish`.
    Published,
}

impl Location {
    /// The working file of a staged output, which is then published.
    fn publish(&mut self) -> Option<PathBuf> {
        match std::mem::replace(self, Self::Published) {
            Self::Staged { working } => Some(working),
            unstaged @ (Self::InPlace | Self::Published) => {
                *self = unstaged;
                None
            }
        }
    }
}

struct DisplacedOutput {
    original: PathBuf,
    aside: PathBuf,
    identity: Option<bald_output_stage::FileIdentity>,
}

#[derive(Default)]
struct TransactionState {
    touched: Vec<TrackedOutput>,
    displaced: Vec<DisplacedOutput>,
    after_publish: Vec<(Effect, Effect)>,
    /// Retractions of the deferred records a publish ran; a rollback runs
    /// them, and commit, the terminal success, discards them.
    published: Vec<Effect>,
}

type Effect = Box<dyn FnOnce() + Send>;
pub type ArtifactCheck = Box<dyn Fn(&Path, bool) -> Result<()> + Send + Sync>;

/// Exact output files owned by one link invocation.
///
/// On Unix each output is written at its working file and `publish` renames it into place
/// complete (see `bald_output_stage`), reusing the previous output's storage where allowed. On
/// failure, only an inode recorded after a successful open is removed, and a previous output
/// swapped out is put back. Superseded files are kept until the parent has observed success
/// because unlinking a large resident image can otherwise dominate the visible link time.
///
/// The transaction also owns the link's staging (working files and the
/// in-place reuse policy), so links in one process never share it.
///
/// `commit` and `rollback` take the transaction by value, so nothing can
/// write, publish or register an effect after either has run:
///
/// ```compile_fail,E0382
/// let transaction = bald_output_io::OutputTransaction::default();
/// transaction.rollback().unwrap();
/// transaction.publish().unwrap();
/// ```
///
/// ```compile_fail,E0382
/// let transaction = bald_output_io::OutputTransaction::default();
/// let _committed = transaction.commit();
/// transaction.rollback().unwrap();
/// ```
#[derive(Default)]
pub struct OutputTransaction {
    state: std::sync::Mutex<TransactionState>,
    staging: Staging,
    artifact_check: Option<ArtifactCheck>,
}

impl std::fmt::Debug for OutputTransaction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("OutputTransaction").finish_non_exhaustive()
    }
}

impl OutputTransaction {
    /// Validate a side output before any existing main output is reused.
    pub fn check_artifact(&self, path: &Path) -> Result<()> {
        self.artifact_check.as_ref().map_or(Ok(()), |check| check(path, false))
    }

    pub fn with_artifact_check(mut self, check: ArtifactCheck) -> Self {
        self.artifact_check = Some(check);
        self
    }

    fn path_key(&self, path: &Path) -> Result<PathBuf> {
        self.staging.claimed_path(path).map(Ok).unwrap_or_else(|| path_key(path))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, TransactionState> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
    /// This link's staged outputs (see `bald_output_stage::staging`).
    pub fn staging(&self) -> &Staging {
        &self.staging
    }
    /// The file to open for the output `path` now: its working file while
    /// this link stages it.
    pub fn resolve<'p>(&self, path: &'p Path) -> std::borrow::Cow<'p, Path> {
        self.staging.resolve(path)
    }
    /// See `Staging::reuse_in_place_only_when_unused`.
    pub fn reuse_in_place_only_when_unused(&self) {
        self.staging.reuse_in_place_only_when_unused();
    }

    fn record_displaced(&self, original: &Path, aside: PathBuf) {
        let mut state = self.state();
        state.displaced.push(DisplacedOutput {
            original: original.to_owned(),
            identity: bald_output_stage::entry_identity(&aside).ok(),
            aside,
        });
    }

    fn ensure_path_untracked(&self, path: &Path) -> Result<()> {
        let state = self.state();
        if state.touched.is_empty() {
            return Ok(());
        }
        drop(state);
        let key = self.path_key(path)?;
        let state = self.state();
        if state.touched.iter().any(|output| output.key == key) {
            bail!("output artifact path {} is used more than once", path.display());
        }
        Ok(())
    }
    /// Record the exact inode before any output bytes are changed.
    fn track_opened(&self, path: &Path, file: &std::fs::File) -> Result<()> {
        self.track(path, Location::InPlace, file)
    }
    /// `track_opened` for an output written at `working` until published
    /// (see `bald_output_stage`).
    pub fn track_staged(&self, path: &Path, working: &Path, file: &std::fs::File) -> Result<()> {
        self.track(path, Location::Staged { working: working.to_owned() }, file)
    }

    fn track(&self, path: &Path, location: Location, file: &std::fs::File) -> Result<()> {
        let metadata = file
            .metadata()
            .map_err(|error| io_msg(error, format!("cannot inspect opened output file {}", path.display())))?;
        let identity = bald_output_stage::file_identity(file, &metadata)
            .with_context(|| format!("cannot identify opened output file {}", path.display()))?;
        let key = self.path_key(path)?;
        let mut state = self.state();
        if let Some(existing) = state.touched.iter().find(|output| output.key == key) {
            if existing.identity != identity {
                return Err(bald_error::internal("internal error: output path was reopened as a different file"));
            }
            return Ok(());
        }
        state.touched.push(TrackedOutput { path: path.to_owned(), key, identity, location });
        Ok(())
    }
    /// Drop `path` after a patch that staged it failed: its working file may
    /// be torn, so it is removed, and a full link may then open the path
    /// afresh in this transaction.
    pub fn discard(&self, path: &Path) -> Result<()> {
        let key = self.path_key(path)?;
        let output = {
            let mut state = self.state();
            let Some(index) = state.touched.iter().position(|output| output.key == key) else {
                return Ok(());
            };
            state.touched.remove(index)
        };
        remove_tracked_output(&self.staging, &output)
    }
    /// Rename every staged output into place (see `bald_output_stage`). The
    /// previous outputs are kept until commit, as superseded files, so a
    /// rollback can still put them back.
    pub fn publish(&self) -> Result<()> {
        let mut state = self.state();
        if let Some(check) = &self.artifact_check {
            for output in &state.touched {
                if matches!(output.location, Location::Staged { .. } | Location::InPlace) {
                    check(&output.path, true)?;
                }
            }
        }
        let TransactionState { touched, displaced, after_publish, .. } = &mut *state;
        for output in touched.iter_mut() {
            let Some(working) = output.location.publish() else {
                continue;
            };
            let previous = bald_output_stage::publish(&working, &output.path)
                .map_err(|error| io_msg(error, format!("cannot publish output file {}", output.path.display())));
            self.staging.unstage(&output.path);
            match previous {
                Ok(Some(aside)) => displaced.push(DisplacedOutput {
                    original: output.path.clone(),
                    identity: bald_output_stage::entry_identity(&aside).ok(),
                    aside,
                }),
                Ok(None) => {}
                Err(error) => {
                    output.location = Location::Staged { working };
                    return Err(error);
                }
            }
        }
        let after_publish = std::mem::take(after_publish);
        drop(state);
        if after_publish.is_empty() {
            return Ok(());
        }
        let mut retractions = Vec::with_capacity(after_publish.len());
        for (record, retract) in after_publish {
            record();
            retractions.push(retract);
        }
        self.state().published.extend(retractions);
        Ok(())
    }
    /// Run `record` once every output is in place at its path, after the
    /// next successful `publish`: what it reads (a ctime the rename moves)
    /// is then what a later link will see. Publication precedes the
    /// invocation's success, so a rollback after `record` ran runs `retract`
    /// (newest first, before outputs are restored) to withdraw what `record`
    /// wrote; a rollback before it drops both. Commit discards `retract`.
    pub fn after_publish(&self, record: impl FnOnce() + Send + 'static, retract: impl FnOnce() + Send + 'static) {
        self.state().after_publish.push((Box::new(record), Box::new(retract)));
    }
    /// Publish every tracked output and make it durable from the
    /// transaction's perspective. Superseded inodes remain available for
    /// deferred deletion through the returned `CommittedOutputs`. A failed
    /// publication hands the transaction back, still open, for rollback.
    pub fn commit(mut self) -> Result<CommittedOutputs, CommitFailure> {
        if let Err(error) = self.publish() {
            return Err(CommitFailure { error, transaction: Box::new(self) });
        }
        // Emptied, the dropped transaction has nothing left to roll back.
        let state = std::mem::take(self.state.get_mut().unwrap_or_else(|p| p.into_inner()));
        Ok(CommittedOutputs { displaced: state.displaced, _staging: std::mem::take(&mut self.staging) })
    }
    /// Remove outputs this link touched and restore any predecessor which was
    /// renamed aside. Identity checks prevent deleting an unrelated file that
    /// replaced the output path concurrently.
    pub fn rollback(mut self) -> Result<()> {
        self.roll_back()
    }

    fn roll_back(&mut self) -> Result<()> {
        let TransactionState { touched, displaced, published, .. } =
            std::mem::take(self.state.get_mut().unwrap_or_else(|p| p.into_inner()));
        // Withdraw records of the abandoned generation before its files go.
        for retract in published.into_iter().rev() {
            retract();
        }

        let mut failures = Vec::new();
        for output in touched.into_iter().rev() {
            if let Err(error) = remove_tracked_output(&self.staging, &output) {
                failures.push(error.to_string());
            }
        }
        for old in displaced.into_iter().rev() {
            if old.identity.is_none() || bald_output_stage::entry_identity(&old.aside).ok() != old.identity {
                failures.push(format!(
                    "cannot restore previous output {}: saved entry changed ({})",
                    old.original.display(),
                    old.aside.display()
                ));
                continue;
            }
            // A dangling symlink still occupies the name and may belong to
            // another writer. Following it would mistake that name for empty.
            if old.original.symlink_metadata().is_ok() {
                failures.push(format!(
                    "cannot restore previous output {}: the output path is occupied (saved as {})",
                    old.original.display(),
                    old.aside.display()
                ));
                continue;
            }
            if let Err(error) = bald_output_stage::restore_absent(&old.aside, &old.original) {
                failures.push(format!(
                    "cannot restore previous output {} from {}: {error}",
                    old.original.display(),
                    old.aside.display()
                ));
            }
        }
        if failures.is_empty() { Ok(()) } else { bail!("{}", failures.join("; ")) }
    }
    /// The final paths of the outputs this transaction tracks.
    pub fn paths(&self) -> Vec<PathBuf> {
        self.state().touched.iter().map(|output| output.path.clone()).collect()
    }
}

/// Failed `OutputTransaction::commit`: the transaction is still open.
pub struct CommitFailure {
    pub error: anyhow::Error,
    /// Boxed: a transaction is large, and the error path is cold.
    pub transaction: Box<OutputTransaction>,
}

impl std::fmt::Debug for CommitFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("CommitFailure").field("error", &self.error).finish_non_exhaustive()
    }
}

/// `?` keeps the error and drops the transaction, which rolls it back.
impl From<CommitFailure> for anyhow::Error {
    fn from(failure: CommitFailure) -> Self {
        failure.error
    }
}

pub struct CommittedOutputs {
    displaced: Vec<DisplacedOutput>,
    /// Keeps working-name claims until the committed outputs are released.
    _staging: Staging,
}

impl CommittedOutputs {
    /// The previous outputs renamed aside, still the saved files, for
    /// deletion once the caller has observed success.
    pub fn take_superseded(self) -> Vec<PathBuf> {
        self.displaced
            .into_iter()
            .filter(|output| {
                output.identity.is_some() && bald_output_stage::entry_identity(&output.aside).ok() == output.identity
            })
            .map(|output| output.aside)
            .collect()
    }
}

impl Drop for OutputTransaction {
    fn drop(&mut self) {
        let _rollback_result = self.roll_back();
    }
}

fn remove_tracked_output(staging: &Staging, output: &TrackedOutput) -> Result<()> {
    if let Location::Staged { working } = &output.location {
        staging.unstage(&output.path);
        bald_output_stage::remove_if_same_file(working, output.identity);
        return Ok(());
    }
    let identity = match bald_output_stage::entry_identity(&output.path) {
        Ok(identity) => identity,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_lit(error, "cannot inspect failed output")),
    };
    // A removed regular file's inode number can be reused by a replacement
    // symlink. The owned output was regular; never remove another file kind.
    if identity != output.identity || !output.path.symlink_metadata().is_ok_and(|metadata| metadata.is_file()) {
        bail!("cannot remove failed output {}: the path now names a different file", output.path.display());
    }
    std::fs::remove_file(&output.path)
        .map_err(|error| io_msg(error, format!("cannot remove failed output {}", output.path.display())))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputMode {
    Regular,
    Executable,
}
/// Write a fully assembled output through the same ownership protocol as the
/// mmap writer.
///
/// Modern Windows copies large local outputs through a mapping in parallel. Other hosts keep one
/// serial `write_all`: on macOS parallel `pwrite` was slower, and a writable output mmap was
/// byte-correct but macOS refused to execute the signed vnode.
pub fn write_file(path: &Path, bytes: &[u8], transaction: &OutputTransaction, mode: OutputMode) -> Result<()> {
    write_file_mode(path, bytes, transaction, mode, true)
}
/// Write independently of any previous inode, which may still back an input
/// mapping. Required when image output overlaps readers in PDB generation.
/// The transaction restores the predecessor if either parallel job fails.
pub fn write_fresh_file(path: &Path, bytes: &[u8], transaction: &OutputTransaction, mode: OutputMode) -> Result<()> {
    write_file_mode(path, bytes, transaction, mode, false)
}

fn write_file_mode(
    path: &Path,
    bytes: &[u8],
    transaction: &OutputTransaction,
    mode: OutputMode,
    reuse: bool,
) -> Result<()> {
    if let Some(mut file) = open_special(path)? {
        return file.write_all(bytes).map_err(|error| io_msg(error, format!("cannot write {}", path.display())));
    }
    let (mut file, _) = open_output_mode(path, transaction, mode, reuse)?;
    #[cfg(windows)]
    if bytes.len() >= 64 * 1024 * 1024
        && bald_output_windows_map::image_mapping_supported()
        && bald_output_windows_map::local_mapping(&transaction.resolve(path), &file)
    {
        use rayon::prelude::*;
        file.set_len(bytes.len() as u64)?;
        // SAFETY: a transaction-owned output file, sized before mapping, with
        // no concurrent writers. Rayon splits the mapping into disjoint ranges.
        let mut map = unsafe { MmapMut::map_mut(&file) }?;
        map.par_chunks_mut(1024 * 1024)
            .zip(bytes.par_chunks(1024 * 1024))
            .for_each(|(output, input)| output.copy_from_slice(input));
        drop(map);
        return Ok(());
    }
    file.set_len(0).map_err(|error| io_msg(error, format!("cannot truncate output file {}", path.display())))?;
    file.write_all(bytes).map_err(|error| io_msg(error, format!("cannot write {}", path.display())))?;
    #[cfg(unix)]
    if mode == OutputMode::Executable {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(bald_output_stage::output_mode(true)))
            .map_err(|error| io_msg(error, format!("cannot set permissions on {}", path.display())))?;
    }
    Ok(())
}
/// Create a side artifact on a fresh inode owned by this transaction.
///
/// Side outputs are not on the ordinary link's hot path, so preserving their
/// predecessor on failure is more valuable than reusing its page cache.
pub fn create_artifact(path: &Path, transaction: &OutputTransaction) -> Result<std::fs::File> {
    // `-Map=-`, `--why-extract=-` and the like: standard output, as lld
    // (and GNU ld's -Map) read the name.
    let stdout = path.as_os_str() == "-";
    if stdout || bald_special_output::is_special(path) {
        transaction.check_artifact(path)?;
        return if stdout { standard_output() } else { open_special_file(path) };
    }
    if let Some(file) = try_open_staged(path, transaction, OutputMode::Regular, false)? {
        return Ok(file.0);
    }
    transaction.check_artifact(path)?;
    open_in_place(path, transaction, OutputMode::Regular, false).map(|(file, _)| file)
}

/// This process's standard output as a file of its own. Whatever the
/// process printed before is flushed first, so the two stay in order.
fn standard_output() -> Result<std::fs::File> {
    std::io::stdout().flush().map_err(|error| io_lit(error, "cannot write standard output"))?;
    #[cfg(unix)]
    let handle = std::os::fd::AsFd::as_fd(&std::io::stdout()).try_clone_to_owned();
    #[cfg(windows)]
    let handle = std::os::windows::io::AsHandle::as_handle(&std::io::stdout()).try_clone_to_owned();
    Ok(std::fs::File::from(handle.map_err(|error| io_lit(error, "cannot write standard output"))?))
}

/// A path naming a device, FIFO or `/dev/stdout` (see
/// `bald_special_output::is_special`), opened to write through as GNU ld
/// and lld do: renaming it aside, or publishing a working file over it,
/// would replace the node with a regular file (`/dev/null` itself, for a
/// link run as root) and leave a reader of the FIFO waiting forever.
fn open_special(path: &Path) -> Result<Option<std::fs::File>> {
    if !bald_special_output::is_special(path) {
        return Ok(None);
    }
    open_special_file(path).map(Some)
}

fn open_special_file(path: &Path) -> Result<std::fs::File> {
    OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|error| io_msg(error, format!("cannot open output file {}", path.display())))
}

/// Write a fully assembled side artifact while preserving any predecessor
/// until the whole link commits.
pub fn write_artifact(path: &Path, bytes: &[u8], transaction: &OutputTransaction) -> Result<()> {
    let mut file = create_artifact(path, transaction)?;
    file.write_all(bytes).map_err(|error| io_msg(error, format!("cannot write output artifact {}", path.display())))
}

/// Adopt a private clone only after its caller has proven the patch or payload.
pub fn adopt_prepared_artifact(
    path: &Path,
    ready: bald_output_clone::Ready,
    transaction: &OutputTransaction,
) -> Result<std::fs::File> {
    let change = bald_output_stage::cleanup::WorkingFileGuard::new()?;
    bald_output_stage::cleanup::forget(ready.path());
    transaction.staging.stage(path, ready.path());
    drop(change);
    transaction.track_staged(path, ready.path(), ready.file())?;
    Ok(ready.into_file())
}

/// Stage a copy-on-write clone of an opened, verified artifact where supported.
pub fn clone_artifact(
    path: &Path,
    source: &std::fs::File,
    transaction: &OutputTransaction,
    mode: OutputMode,
) -> Result<Option<std::fs::File>> {
    #[cfg(target_os = "macos")]
    {
        transaction.ensure_path_untracked(path)?;
        let Some(working) = transaction.staging.working_path(path) else {
            return Ok(None);
        };
        transaction.staging.clear_leftovers(path, &working);
        bald_output_clone::copy(source, &working, mode == OutputMode::Executable)?
            .map(|ready| adopt_prepared_artifact(path, ready, transaction))
            .transpose()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, source, transaction, mode);
        Ok(None)
    }
}

/// Prepare a private copy, or a fresh inode with no source, during proof.
/// Dropping a pending clone on a declined proof removes it and leaves the output.
pub fn prepare_signed_patch(
    path: &Path,
    source: Option<&std::fs::File>,
    transaction: &OutputTransaction,
) -> Result<Option<bald_output_clone::Pending>> {
    #[cfg(target_os = "macos")]
    {
        transaction.ensure_path_untracked(path)?;
        let Some(working) = transaction.staging.working_path(path) else {
            return Ok(None);
        };
        transaction.staging.clear_leftovers(path, &working);
        Ok(Some(bald_output_clone::Pending::start(source, working, true, transaction.staging.clone())?))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, source, transaction);
        Ok(None)
    }
}

/// Stage an empty executable inode for a dense signed patch to populate.
pub fn fresh_signed_patch(path: &Path, transaction: &OutputTransaction) -> Result<std::fs::File> {
    open_output_mode(path, transaction, OutputMode::Executable, false).map(|(file, _)| file)
}

/// Stage a signed patch without overlapping preparation (see prepare_signed_patch).
pub fn stage_signed_patch(
    path: &Path,
    file: &std::fs::File,
    transaction: &OutputTransaction,
) -> Result<Option<std::fs::File>> {
    stage_prepared_signed_patch(path, file, transaction, None)
}

/// Darwin caches signatures by vnode. Publish only a fresh inode, keeping
/// unchanged APFS blocks shared and writing just the patch's changed pages.
pub fn stage_prepared_signed_patch(
    path: &Path,
    file: &std::fs::File,
    transaction: &OutputTransaction,
    prepared: Option<bald_output_clone::Pending>,
) -> Result<Option<std::fs::File>> {
    #[cfg(target_os = "macos")]
    {
        let cloned = match prepared {
            Some(pending) => {
                pending.finish()?.map(|ready| adopt_prepared_artifact(path, ready, transaction)).transpose()?
            }
            None => clone_artifact(path, file, transaction, OutputMode::Executable)?,
        };
        if let Some(cloned) = cloned {
            return Ok(Some(cloned));
        }
        let (mut fresh, _) = open_output_mode(path, transaction, OutputMode::Executable, false)?;
        use std::io::{Seek as _, SeekFrom};
        let mut reader = file;
        reader.seek(SeekFrom::Start(0))?;
        std::io::copy(&mut reader, &mut fresh)?;
        Ok(Some(fresh))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = prepared;
        stage_for_patch(path, file, transaction, OutputMode::Executable)?;
        Ok(None)
    }
}

/// Populate a PDB directly in a zero-filled output, preserving transaction
/// rollback. Local Windows PDBs avoid a second multi-gigabyte allocation/copy;
/// other destinations retain the buffered writer.
pub fn write_pdb_artifact(
    path: &Path,
    size: usize,
    transaction: &OutputTransaction,
    populate: &mut dyn FnMut(&mut [u8]) -> Result<()>,
) -> Result<()> {
    let mut file = create_artifact(path, transaction)?;
    #[cfg(windows)]
    if size >= 4 * 1024 * 1024 && bald_output_windows_map::local_mapping(&transaction.resolve(path), &file) {
        file.set_len(size as u64)?;
        // SAFETY: a fresh, zero-filled transaction-owned file, with its exact
        // length fixed before mapping and no concurrent file writers.
        let mut map = unsafe { MmapMut::map_mut(&file) }?;
        populate(&mut map)?;
        drop(map);
        return Ok(());
    }
    let mut bytes = vec![0; size];
    populate(&mut bytes)?;
    file.write_all(&bytes).map_err(|error| io_msg(error, format!("cannot write PDB {}", path.display())))
}

/// Identify a destination by its parent directory and entry name, including
/// when the destination does not yet exist.
pub fn path_key(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|error| io_lit(error, "cannot resolve output artifact path from the current directory"))?
            .join(path)
    };
    let Some(parent) = absolute.parent() else {
        return Ok(absolute);
    };
    let parent = std::fs::canonicalize(parent).map_err(|error| {
        io_msg(error, format!("cannot resolve parent directory for output file {}", absolute.display()))
    })?;
    Ok(absolute.file_name().map_or(parent.clone(), |name| parent.join(name)))
}

/// Open the output at its working file: the existing output when it may be reused, else a fresh
/// inode (an O_TRUNC open would stall while the kernel frees every resident page); a previous
/// output swapped out at publish is deleted after the parent process has been released. See the
/// caller's join: this runs concurrently with symbol collection.
pub fn open_output(path: &Path, transaction: &OutputTransaction) -> Result<(std::fs::File, bool)> {
    open_output_mode(path, transaction, OutputMode::Executable, true)
}

pub fn open_regular_output(path: &Path, transaction: &OutputTransaction) -> Result<(std::fs::File, bool)> {
    open_output_mode(path, transaction, OutputMode::Regular, true)
}

fn displaced_path(path: &Path) -> PathBuf {
    let mut candidate = path.as_os_str().to_owned();
    candidate.push(format!(".bald-old-{}", std::process::id()));
    let first = PathBuf::from(candidate);
    if !first.exists() {
        return first;
    }
    for suffix in 1u32.. {
        let mut candidate = path.as_os_str().to_owned();
        candidate.push(format!(".bald-old-{}-{suffix}", std::process::id()));
        let candidate = PathBuf::from(candidate);
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!()
}

fn open_output_mode(
    path: &Path,
    transaction: &OutputTransaction,
    mode: OutputMode,
    reuse: bool,
) -> Result<(std::fs::File, bool)> {
    match try_open_staged(path, transaction, mode, reuse)? {
        Some(opened) => Ok(opened),
        None => open_in_place(path, transaction, mode, reuse),
    }
}

fn try_open_staged(
    path: &Path,
    transaction: &OutputTransaction,
    mode: OutputMode,
    reuse: bool,
) -> Result<Option<(std::fs::File, bool)>> {
    match transaction.staging.working_path(path) {
        Some(working) => open_staged(path, working, transaction, mode, reuse),
        None => Ok(None),
    }
}

#[cold]
fn open_in_place(
    path: &Path,
    transaction: &OutputTransaction,
    mode: OutputMode,
    reuse: bool,
) -> Result<(std::fs::File, bool)> {
    // Where no working file can be made (an unwritable directory), write in
    // place. Reusing the existing file preserves allocated page-cache storage. The
    // caller restores the zero contract for bytes not covered by copy jobs.
    // Files that cannot be reused are renamed aside before creating a new
    // file; the transaction owns restoration and displaced-file cleanup.
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if reuse
            && bald_output_stage::reusable_metadata(&metadata, mode == OutputMode::Executable)
            && let Ok(file) = OpenOptions::new().read(true).write(true).open(path)
            && bald_output_stage::reusable_handle(&file)
            && transaction.staging.may_overwrite(&file)
        {
            transaction.track_opened(path, &file)?;
            return Ok((file, true));
        }
        transaction.ensure_path_untracked(path)?;
        if !metadata.is_dir() {
            let temporary = displaced_path(path);
            std::fs::rename(path, &temporary)
                .map_err(|error| io_msg(error, format!("cannot replace output file {}", path.display())))?;
            transaction.record_displaced(path, temporary);
        }
    } else {
        transaction.ensure_path_untracked(path)?;
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(if mode == OutputMode::Executable { 0o777 } else { 0o666 });
    let file =
        options.open(path).map_err(|error| io_msg(error, format!("cannot create output file {}", path.display())))?;
    transaction.track_opened(path, &file)?;
    Ok((file, false))
}

/// After renaming `path` to `working`: the file moved must be `file`, the one
/// opened and probed; else the rename is undone.
fn check_moved(path: &Path, working: &Path, file: &std::fs::File) -> Result<()> {
    let identity =
        |md: std::io::Result<std::fs::Metadata>| md.ok().and_then(|md| bald_output_stage::file_identity(file, &md));
    let moved = identity(std::fs::symlink_metadata(working));
    if moved.is_none() || moved != identity(file.metadata()) {
        let _ = std::fs::rename(working, path);
        bail!("output file {} changed while it was opened", path.display());
    }
    Ok(())
}

/// Stage an existing output for patching in place, once the patch is proven
/// and before its first write: rename it to its working file and track it,
/// so a patch interrupted outright leaves no torn file at `path`; `publish`
/// puts it back. `file` is the output as the patch opened and validated it.
/// On Linux, an output another process has loaded is refused when it may not
/// be overwritten (see `Staging::may_overwrite`): link it in full.
/// Elsewhere nothing can tell, and a patch writes as before.
/// An output a full link would not reuse in place (see
/// `bald_output_stage::reusable_metadata`: a hard link's peer, an unusual
/// mode) is refused too, so the full link gives it a fresh inode.
pub fn stage_for_patch(
    path: &Path,
    file: &std::fs::File,
    transaction: &OutputTransaction,
    mode: OutputMode,
) -> Result<()> {
    stage(path, file, transaction, mode, None)
}

/// [`stage_for_patch`] for an output whose copy bald keeps at `kept`: on
/// Windows that copy is a hard link of the output, which the patch writes
/// through, so it does not count as another name.
pub fn stage_retained_for_patch(
    path: &Path,
    file: &std::fs::File,
    transaction: &OutputTransaction,
    mode: OutputMode,
    kept: &Path,
) -> Result<()> {
    stage(path, file, transaction, mode, Some(kept))
}

fn stage(
    path: &Path,
    file: &std::fs::File,
    transaction: &OutputTransaction,
    mode: OutputMode,
    kept: Option<&Path>,
) -> Result<()> {
    if cfg!(target_os = "linux")
        && let Err(reason) = transaction.staging.check_overwrite(file)
    {
        bail!("{}: {reason}", path.display());
    }
    if !std::fs::symlink_metadata(path)
        .is_ok_and(|metadata| bald_output_stage::reusable_metadata(&metadata, mode == OutputMode::Executable))
        || !kept.map_or_else(
            || bald_output_stage::reusable_handle(file),
            |kept| bald_output_stage::reusable_handle_beside(file, kept),
        )
    {
        bail!("{} is not reused in place", path.display());
    }
    // A rename refused (a PDB a debugger holds without delete sharing, an
    // unwritable directory) leaves the patch writing in place, as before.
    transaction.ensure_path_untracked(path)?;
    let change = bald_output_stage::cleanup::WorkingFileGuard::new()?;
    if let Some(working) = transaction.staging.working_path(path)
        && std::fs::rename(path, &working).is_ok()
    {
        check_moved(path, &working, file)?;
        transaction.staging.stage(path, &working);
        drop(change);
        return transaction.track(path, Location::Staged { working }, file);
    }
    drop(change);
    transaction.track_opened(path, file)
}

/// Open `path` for writing at its working file (see `bald_output_stage`).
/// An existing output that may be reused is renamed there, keeping its
/// page-cache storage; else a fresh working file is created and the old
/// output stays in place until `publish` swaps the two. `None` when no
/// working file can be created: the caller writes in place.
fn open_staged(
    path: &Path,
    working: PathBuf,
    transaction: &OutputTransaction,
    mode: OutputMode,
    reuse: bool,
) -> Result<Option<(std::fs::File, bool)>> {
    transaction.ensure_path_untracked(path)?;
    transaction.staging.clear_leftovers(path, &working);
    let existing = std::fs::symlink_metadata(path).ok();
    if existing.as_ref().is_some_and(std::fs::Metadata::is_dir) {
        let text = format!("cannot open output file {}: Is a directory", path.display());
        return Err(bald_error::message(bald_error_core::ErrorKind::Environment, text).into_anyhow());
    }
    let change = bald_output_stage::cleanup::WorkingFileGuard::new()?;
    if let Some(metadata) = &existing
        && reuse
        && bald_output_stage::reusable_metadata(metadata, mode == OutputMode::Executable)
        && let Ok(file) = OpenOptions::new().read(true).write(true).open(path)
        && bald_output_stage::reusable_handle(&file)
        && transaction.staging.may_overwrite(&file)
        && std::fs::rename(path, &working).is_ok()
    {
        check_moved(path, &working, &file)?;
        transaction.staging.stage(path, &working);
        drop(change);
        transaction.track(path, Location::Staged { working }, &file)?;
        return Ok(Some((file, true)));
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(if mode == OutputMode::Executable { 0o777 } else { 0o666 });
    let Ok(file) = options.open(&working) else {
        return Ok(None);
    };
    transaction.staging.stage(path, &working);
    drop(change);
    transaction.track(path, Location::Staged { working }, &file)?;
    Ok(Some((file, false)))
}
