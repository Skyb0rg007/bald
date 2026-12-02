//! Publish LLVMgold's assembly after its successful, process-ending callback.
pub mod saved;
use anyhow::{Context, Result};
#[cfg(all(target_os = "linux", target_env = "gnu"))]
use bald_error::implementation::io_context as io_lit;
use bald_error::implementation::{io_context_message, literal, message};
use bald_lto_control::Control;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub const STATUS_HOOK: bool = cfg!(all(target_os = "linux", target_env = "gnu"));

pub struct Registration(Arc<AtomicBool>);
impl Drop for Registration {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

/// No borrowed compiler state survives across the C process-exit boundary.
pub struct Publication {
    pub directory: PathBuf,
    pub files: Vec<(PathBuf, PathBuf)>,
    /// LLVM saved stages are discovered after the backend finishes, then
    /// published with the primary output in the same replacement transaction.
    pub sidecars: Option<(PathBuf, PathBuf)>,
}

struct Replacement {
    target: PathBuf,
    prepared: tempfile::TempPath,
    backup: Option<tempfile::TempPath>,
    moved_old: bool,
    installed: bool,
}

fn temporary(target: &Path) -> Result<tempfile::TempPath> {
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    Ok(tempfile::Builder::new().prefix(".bald-lto-assembly-").tempfile_in(parent)?.into_temp_path())
}

impl Publication {
    pub fn publish(&self) -> Result<()> {
        self.publish_with(|source, target| std::fs::rename(source, target))
    }

    fn publish_with(&self, mut install: impl FnMut(&Path, &Path) -> std::io::Result<()>) -> Result<()> {
        let mut files = self.files.clone();
        if let Some((source, target)) = &self.sidecars {
            let parent = source.parent().context("LTO stage prefix has no directory")?;
            let prefix = source.file_name().and_then(|name| name.to_str()).context("invalid LTO stage prefix")?;
            for entry in std::fs::read_dir(parent)? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(suffix) = name.to_str().and_then(|name| name.strip_prefix(prefix)) else { continue };
                // Stage names are LLVM-owned ASCII suffixes such as
                // .0.0.preopt.bc, .index.bc, and .resolution.txt.
                if suffix.starts_with('.') && entry.file_type()?.is_file() {
                    let mut destination = target.as_os_str().to_owned();
                    destination.push(suffix);
                    files.push((entry.path(), PathBuf::from(destination)));
                }
            }
        }
        let mut replacements = Vec::new();
        // Stage every replacement before touching any existing output. A bad
        // destination or missing directory cannot leave a partially published set.
        for (source, target) in &files {
            if !source.is_file() {
                continue;
            }
            let prepared = temporary(target).with_context(|| format!("preparing LTO assembly {}", target.display()))?;
            match std::fs::rename(source, &prepared) {
                Err(error) if error.kind() == std::io::ErrorKind::CrossesDevices => {
                    std::fs::copy(source, &prepared)?;
                    std::fs::set_permissions(&prepared, source.metadata()?.permissions())?;
                }
                result => result?,
            }
            let backup = match std::fs::symlink_metadata(target) {
                Ok(metadata) => {
                    if metadata.is_dir() {
                        return Err(message(format!("LTO assembly target {} is a directory", target.display())));
                    }
                    Some(temporary(target)?)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            replacements.push(Replacement {
                target: target.clone(),
                prepared,
                backup,
                moved_old: false,
                installed: false,
            });
        }
        if replacements.is_empty() {
            return Err(literal("LLVMgold produced no assembly outputs"));
        }
        let result = (|| -> Result<()> {
            for replacement in &mut replacements {
                if let Some(backup) = &replacement.backup {
                    std::fs::rename(&replacement.target, backup)?;
                    replacement.moved_old = true;
                }
            }
            for replacement in &mut replacements {
                install(&replacement.prepared, &replacement.target).map_err(|error| {
                    io_context_message(error, format!("publishing LTO assembly {}", replacement.target.display()))
                })?;
                replacement.installed = true;
            }
            Ok(())
        })();
        if let Err(error) = result {
            let mut recovery = Vec::new();
            for replacement in replacements.iter_mut().rev() {
                if replacement.installed {
                    let _ = std::fs::remove_file(&replacement.target);
                }
                if replacement.moved_old {
                    let backup = replacement.backup.take().expect("moved output has backup");
                    if std::fs::rename(&backup, &replacement.target).is_err() {
                        recovery.push(backup.to_path_buf());
                        // Preserve the recovery copy when rollback permissions fail.
                        std::mem::forget(backup);
                    }
                }
            }
            if !recovery.is_empty() {
                return Err(error.context(format!("old assembly retained at {recovery:?}")));
            }
            return Err(error);
        }
        Ok(())
    }
}

/// Publish staged files before reporting a successful one-shot LLVMgold exit.
pub fn register(publication: Publication) -> Result<Option<Registration>> {
    register_exit(Some(publication))
}

/// Report a successful one-shot LLVMgold exit that publishes its own files.
pub fn register_completion() -> Result<Option<Registration>> {
    register_exit(None)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn register_exit(publication: Option<Publication>) -> Result<Option<Registration>> {
    use std::ffi::{c_int, c_void};
    unsafe extern "C" {
        fn on_exit(callback: unsafe extern "C" fn(c_int, *mut c_void), argument: *mut c_void) -> c_int;
    }
    struct Completion {
        publication: Option<Publication>,
        active: Arc<AtomicBool>,
    }
    unsafe extern "C" fn complete(status: c_int, argument: *mut c_void) {
        let result = std::panic::catch_unwind(|| {
            // SAFETY: registration transfers this sole owned Box to the hook.
            let completion = unsafe { Box::from_raw(argument.cast::<Completion>()) };
            let finished = status == 0 && completion.active.load(Ordering::Relaxed);
            if let Some(publication) = &completion.publication {
                let result = if finished { publication.publish() } else { Ok(()) };
                let _ = std::fs::remove_dir_all(&publication.directory);
                result?;
            }
            if finished {
                bald_env::isolated::complete()?;
            }
            Ok::<_, anyhow::Error>(())
        });
        if !matches!(result, Ok(Ok(()))) {
            let message = match result {
                Ok(Err(error)) => format!("bald: cannot finish LTO output: {error:#}\n"),
                Err(_) => "bald: panic while finishing LTO output\n".to_owned(),
                Ok(Ok(())) => unreachable!(),
            };
            // SAFETY: stderr accepts these live bytes; no Rust unwinding or
            // remaining exit callbacks may turn a failed publication into success.
            unsafe {
                libc::write(2, message.as_ptr().cast(), message.len());
                libc::_exit(1);
            }
        }
    }
    let active = Arc::new(AtomicBool::new(true));
    let argument = Box::into_raw(Box::new(Completion { publication, active: active.clone() }));
    // SAFETY: glibc retains the owned context until complete receives it once.
    let status = unsafe { on_exit(complete, argument.cast()) };
    if status != 0 {
        // SAFETY: failed registration retains ownership in this call.
        unsafe {
            drop(Box::from_raw(argument));
        }
        return Err(std::io::Error::last_os_error()).map_err(|error| io_lit(error, "registering LLVMgold completion"));
    }
    Ok(Some(Registration(active)))
}

/// Other hosts retain the isolated worker compatibility path.
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn register_exit(_publication: Option<Publication>) -> Result<Option<Registration>> {
    Ok(None)
}

/// Select direct full-LTO assembly output after all option guards succeed.
pub fn direct_output<'a>(
    options: &mut Vec<String>,
    output: &'a std::path::Path,
    save_temps: bool,
    full_lto: impl FnOnce() -> bool,
) -> std::borrow::Cow<'a, std::path::Path> {
    if options.iter().any(|option| Control::is(option, &[bald_lto_control::ControlKind::EmitAsm]))
        && (STATUS_HOOK || !bald_env::isolated::active())
        && !save_temps
        && !options.iter().any(|option| {
            option.starts_with("thinlto-index-only")
                || Control::is(option, &[bald_lto_control::ControlKind::EmitIndexFiles])
                || option.strip_prefix("lto-partitions=").is_some_and(|count| count != "1")
        })
        && full_lto()
    {
        options.retain(|option| {
            !Control::is(option, &[bald_lto_control::ControlKind::EmitAsm]) && !option.starts_with("obj-path=")
        });
        options.push("emit-asm".to_owned());
        let mut assembly = output.as_os_str().to_owned();
        assembly.push(".lto.s");
        return std::borrow::Cow::Owned(assembly.into());
    }
    std::borrow::Cow::Borrowed(output)
}

#[cfg(test)]
mod tests {
    use super::Publication;

    #[test]
    fn a_later_install_failure_restores_every_previous_output() {
        let directory = tempfile::tempdir().unwrap();
        let mut files = Vec::new();
        for index in 0..2 {
            let source = directory.path().join(format!("new{index}"));
            let target = directory.path().join(format!("old{index}"));
            std::fs::write(&source, b"new").unwrap();
            std::fs::write(&target, b"old").unwrap();
            files.push((source, target));
        }
        let publication = Publication { directory: directory.path().to_owned(), files, sidecars: None };
        let mut installs = 0;
        let result = publication.publish_with(|source, target| {
            installs += 1;
            if installs == 2 {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            std::fs::rename(source, target)
        });
        let error = result.unwrap_err();
        assert_eq!(error.chain().count(), 2);
        assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.downcast_ref::<String>().unwrap(),
            &format!("publishing LTO assembly {}", publication.files[1].1.display())
        );
        for (_, target) in &publication.files {
            assert_eq!(std::fs::read(target).unwrap(), b"old");
        }
    }

    #[test]
    fn rejected_publication_preserves_literal_and_owned_payloads() {
        let directory = tempfile::tempdir().unwrap();
        let mut publication = Publication { directory: directory.path().to_owned(), files: Vec::new(), sidecars: None };
        let error = publication.publish().unwrap_err();
        assert_eq!(error.chain().count(), 1);
        assert_eq!(error.downcast_ref::<&str>(), Some(&"LLVMgold produced no assembly outputs"));
        let source = directory.path().join("input.s");
        std::fs::write(&source, b"assembly").unwrap();
        publication.files.push((source, directory.path().to_owned()));
        let error = publication.publish().unwrap_err();
        assert_eq!(error.chain().count(), 1);
        assert_eq!(
            error.downcast_ref::<String>(),
            Some(&format!("LTO assembly target {} is a directory", directory.path().display()))
        );
    }
}
