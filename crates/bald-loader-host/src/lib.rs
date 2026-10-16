//! Handoff to a dedicated one-shot plugin host without re-expanding response files.
#![cfg(target_os = "linux")]
use anyhow::{Context, Result, ensure};
use bald_response::Arguments;
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::process::CommandExt;
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};

static COMPANION: OnceLock<&'static str> = OnceLock::new();
static ENABLED: AtomicBool = AtomicBool::new(false);
static ARGUMENTS: OnceLock<Arguments> = OnceLock::new();
static OPTIONAL: AtomicBool = AtomicBool::new(false);
static ELIGIBLE: AtomicBool = AtomicBool::new(false);
static SERIAL_LTO: AtomicBool = AtomicBool::new(false);
const REPLAY_OPTION: &str = "--bald-internal-expanded-arguments-fd=";
const MAGIC: &[u8] = b"bald-expanded-arguments-v1\0";

/// Configure before argument retention, libraries or worker threads exist.
pub fn configure(companion: &'static str) {
    let _ = COMPANION.set(companion);
    ENABLED.store(true, Ordering::Relaxed);
    bald_dynamic_library::library::set_process_loader_host(exec);
}

/// Offer an optimized host without requiring it for standalone dynamic installs.
pub fn configure_optional(companion: &'static str) {
    OPTIONAL.store(true, Ordering::Relaxed);
    let _ = COMPANION.set(companion);
    ENABLED.store(true, Ordering::Relaxed);
    bald_dynamic_library::library::set_optional_process_loader_host(|| {
        static ATTEMPTED: AtomicBool = AtomicBool::new(false);
        if !ATTEMPTED.swap(true, Ordering::Relaxed)
            && ELIGIBLE.load(Ordering::Relaxed)
            && companion_path()?.is_file()
        {
            exec()?;
        }
        Ok(())
    });
}

/// Decide at the first actual LTO input whether an extra startup can pay off.
/// Native-object links never call this; required handoffs ignore the hint.
pub fn prepare_optional_handoff(serial: bool, eligible: impl FnOnce() -> bool) {
    SERIAL_LTO.store(serial, Ordering::Relaxed);
    if OPTIONAL.load(Ordering::Relaxed) {
        ELIGIBLE.store(eligible(), Ordering::Relaxed);
    }
}

// A configured frontend is one-shot. Move its existing buffers into process-
// lifetime storage without copying tokens; exec may need them from a worker.
pub fn retain(arguments: &mut Option<Arguments>) -> &Arguments {
    if ENABLED.load(Ordering::Relaxed) {
        ARGUMENTS.get_or_init(|| arguments.take().unwrap())
    } else {
        arguments.as_ref().unwrap()
    }
}

fn snapshot(arguments: &Arguments) -> Result<std::fs::File> {
    // SAFETY: the name is terminated; a successful fd is immediately owned.
    let fd = unsafe { libc::memfd_create(c"bald-expanded-arguments".as_ptr(), libc::MFD_CLOEXEC) };
    let mut file = if fd >= 0 {
        // SAFETY: memfd_create returned a new descriptor with no other owner.
        unsafe { std::fs::File::from_raw_fd(fd) }
    } else {
        // Older kernels or seccomp policies may not provide memfd_create.
        tempfile::tempfile().context("creating anonymous argument snapshot")?
    };
    if file.as_raw_fd() < 3 {
        // SAFETY: duplicate the live file without filling a closed stdio slot.
        let private = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        ensure!(private >= 0, "creating private argument descriptor");
        // SAFETY: successful F_DUPFD_CLOEXEC returns an independently owned fd.
        file = unsafe { std::fs::File::from_raw_fd(private) };
    }
    {
        let mut writer = std::io::BufWriter::new(&mut file);
        writer.write_all(MAGIC)?;
        for argument in arguments.iter() {
            ensure!(!argument.contains('\0'), "NUL in expanded argument");
            writer.write_all(argument.as_bytes())?;
            writer.write_all(&[0])?;
        }
        writer.flush()?;
    }
    file.rewind()?;
    Ok(file)
}

/// Restore the expanded command line in a one-shot companion entry point.
/// # Safety
/// A descriptor named by the private replay option must be unowned by Rust;
/// this function takes ownership of the descriptor inherited through exec.
pub unsafe fn replay(arguments: Arguments) -> bald_error::Result<Arguments> {
    let fd = {
        let mut tokens = arguments.iter();
        let fd = tokens
            .next()
            .and_then(|arg| arg.strip_prefix(REPLAY_OPTION));
        if tokens.next().is_some() { None } else { fd }
    };
    let Some(fd) = fd else {
        return Ok(arguments);
    };
    let restore = || -> Result<Arguments> {
        let fd: i32 = fd.parse().context("invalid expanded-argument descriptor")?;
        ensure!(fd >= 3, "expanded arguments require a private descriptor");
        // SAFETY: fcntl checks this inherited fd before transferring ownership.
        ensure!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0,
            "closed expanded-argument descriptor"
        );
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        let mut magic = vec![0; MAGIC.len()];
        file.read_exact(&mut magic)?;
        ensure!(magic == MAGIC, "invalid expanded-argument snapshot");
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        Ok(Arguments::from_expanded(
            arguments.program().map(ToOwned::to_owned),
            data,
        )?)
    };
    use bald_error::ResultExt as _;
    restore().with_kind(bald_error::ErrorKind::InvalidInvocation)
}

fn companion_path() -> Result<std::path::PathBuf> {
    Ok(
        std::env::current_exe()?
            .with_file_name(COMPANION.get().context("configuring plugin host")?),
    )
}

fn exec() -> Result<()> {
    let current = std::env::current_exe().context("locating linker executable")?;
    let host = current.with_file_name(COMPANION.get().context("configuring plugin host")?);
    ensure!(host != current, "plugin host must differ from the frontend");
    let arguments = ARGUMENTS
        .get()
        .context("retaining original linker arguments")?;
    let snapshot = snapshot(arguments)?;
    let mut command = std::process::Command::new(&host);
    command.arg(format!("{REPLAY_OPTION}{}", snapshot.as_raw_fd()));
    // Plugin hosts use mimalloc. Set the default before its constructors can
    // reserve arenas; setting it in main is too late for the first arena.
    // Serial LTO benefits from eager commitment; parallel hosts commit on
    // demand to bound worker arena RSS. Explicit user options take priority.
    // Preserve both supported environment spellings and the legacy option.
    if [
        "MIMALLOC_ARENA_EAGER_COMMIT",
        "mimalloc_arena_eager_commit",
        "MIMALLOC_EAGER_REGION_COMMIT",
        "mimalloc_eager_region_commit",
    ]
    .iter()
    .all(|key| std::env::var_os(key).is_none())
    {
        command.env(
            "MIMALLOC_ARENA_EAGER_COMMIT",
            if SERIAL_LTO.load(Ordering::Relaxed) {
                "2"
            } else {
                "0"
            },
        );
    }
    if let Some(program) = arguments.program() {
        command.arg0(program);
    }
    // Only this snapshot survives exec, and the companion closes it before
    // linking or forking. Large response files do not consume exec's ARG_MAX.
    // SAFETY: this file remains owned until exec succeeds or returns an error.
    ensure!(
        unsafe { libc::fcntl(snapshot.as_raw_fd(), libc::F_SETFD, 0) } >= 0,
        "preparing expanded arguments for exec: {}",
        std::io::Error::last_os_error()
    );
    // exec preserves the process group, inherited stdio and parent-death signal.
    // It also keeps the original PID when invoked from a Linux worker thread.
    // The fork completion pipe is close-on-exec: its parent falls back to
    // waitpid and receives this host's exit status after the output is ready.
    Err(command.exec()).with_context(|| {
        format!(
            "cannot execute plugin host {}; install it beside {}",
            host.display(),
            current.file_name().unwrap_or_default().to_string_lossy()
        )
    })
}

#[cfg(test)]
mod tests {
    use std::os::fd::IntoRawFd as _;

    #[test]
    fn snapshot_replays_large_tokens_without_expanding_response_files_again() {
        let response = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(response.path(), "must-not-expand").unwrap();
        let tokens = [
            "".to_owned(),
            format!("@{}", response.path().display()),
            "literal 'quotes' \\\" and spaces".to_owned(),
            "x".repeat(3 << 20),
            "".to_owned(),
        ];
        let data: Vec<u8> = tokens.iter().flat_map(|s| s.bytes().chain([0])).collect();
        let arguments =
            bald_response::Arguments::from_expanded(Some("LiNk.ExE".into()), data).unwrap();
        let file = super::snapshot(&arguments).unwrap();
        let fd = file.into_raw_fd();
        let command = format!("{}{fd}\0", super::REPLAY_OPTION).into_bytes();
        // SAFETY: into_raw_fd transferred ownership of the snapshot descriptor.
        let restored = unsafe {
            super::replay(
                bald_response::Arguments::from_expanded(Some("LiNk.ExE".into()), command).unwrap(),
            )
        }
        .unwrap();
        assert_eq!(restored.iter().collect::<Vec<_>>(), tokens);
        assert_eq!(restored.program(), Some(std::ffi::OsStr::new("LiNk.ExE")));
        // SAFETY: F_GETFD only checks whether the transferred fd is still open.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
    }
}
