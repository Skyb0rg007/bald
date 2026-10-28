//! mold's `-run COMMAND ARGS...`: run a build with bald standing in for the
//! system linker.
//!
//! The command runs with an LD_PRELOAD shim (see `shim/bald-wrapper.rs`) that
//! turns every exec or spawn of `ld`, `ld.bfd`, `ld.gold`, `ld.lld`,
//! `ld.mold` or a `<triple>-ld*` variant into an exec of this bald. The shim is
//! compiled with bald and embedded in its binary, so there is no second file
//! to install or keep in step; it is written once per user and content hash.

#[cfg(unix)]
use anyhow::Context;
use anyhow::{Result, bail};
use std::ffi::OsString;
#[cfg(unix)]
use std::path::{Path, PathBuf};

/// The compiled Rust shim; empty on platforms other than Linux.
#[cfg(unix)]
static SHIM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/bald-wrapper.so"));

/// If bald was started as `bald -run ...` (or `--run`), replace this process
/// with the command. Like mold, only the first argument is recognised: `-run`
/// is a mode of the executable, not a link option. Returns `Ok` when no run
/// was requested.
///
/// `first` is the first raw argument, which rules out an ordinary link
/// without copying the process arguments; the command itself is then taken
/// from the raw arguments, so its own `@file`s reach it unexpanded.
pub fn exec_if_requested(first: Option<&str>) -> Result<()> {
    if !matches!(first, Some("-run" | "--run")) {
        return Ok(());
    }
    let mut args = std::env::args_os().skip(1);
    match args.next() {
        Some(flag) if flag == "-run" || flag == "--run" => run(args.collect()),
        _ => Ok(()),
    }
}

/// `ld`-family names the shim substitutes, with or without a cross prefix.
#[cfg(unix)]
fn is_linker(program: &Path) -> bool {
    let Some(name) = program.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    ["ld", "ld.bfd", "ld.gold", "ld.lld", "ld.mold"]
        .iter()
        .any(|linker| {
            name == *linker
                || name
                    .strip_suffix(linker)
                    .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('-'))
        })
}

#[cfg(unix)]
fn run(args: Vec<OsString>) -> Result<()> {
    use std::os::unix::process::CommandExt as _;

    let Some((command, rest)) = args.split_first() else {
        bail!("-run: argument missing");
    };
    let bald = std::env::current_exe().context("-run: cannot locate the bald executable")?;
    let mut preload = shim_path()?.into_os_string();
    // Keep whatever the caller already preloads.
    if let Some(existing) = std::env::var_os("LD_PRELOAD").filter(|value| !value.is_empty()) {
        preload.push(":");
        preload.push(existing);
    }
    // `bald -run ld ...` names the linker itself; run bald directly, as mold
    // does.
    let program = if is_linker(Path::new(command)) {
        bald.as_os_str()
    } else {
        command.as_os_str()
    };
    let error = std::process::Command::new(program)
        .arg0(command)
        .args(rest)
        .env("LD_PRELOAD", preload)
        .env("BALD_PATH", &bald)
        .exec();
    Err(error).with_context(|| format!("-run: cannot execute {}", Path::new(command).display()))
}

#[cfg(not(unix))]
fn run(_args: Vec<OsString>) -> Result<()> {
    bail!("-run is supported only on Linux")
}

/// Where the shim is loaded from: a per-user directory no one else can
/// write, because the object runs inside every process the command starts.
/// The name carries a content hash, so different bald builds never share it.
#[cfg(unix)]
fn shim_path() -> Result<PathBuf> {
    if SHIM.is_empty() {
        bail!("-run is supported only on Linux");
    }
    let dir = private_dir()?;
    let hash = SHIM.iter().fold(0xCBF2_9CE4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3)
    });
    let path = dir.join(format!("bald-wrapper-{hash:016x}.so"));
    if std::fs::read(&path).is_ok_and(|bytes| bytes == SHIM) {
        return Ok(path);
    }
    // Write beside and rename, so a concurrent run never preloads a partial
    // file.
    let temp = dir.join(format!(".bald-wrapper-{}.tmp", std::process::id()));
    std::fs::write(&temp, SHIM)
        .with_context(|| format!("-run: cannot write {}", temp.display()))?;
    std::fs::rename(&temp, &path)
        .with_context(|| format!("-run: cannot install {}", path.display()))?;
    Ok(path)
}

#[cfg(unix)]
fn private_dir() -> Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};

    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    let private = |dir: &Path| {
        preload_directory(dir)
            && std::fs::symlink_metadata(dir)
                .is_ok_and(|meta| meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 == 0)
    };
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from)
        && private(&dir)
    {
        return Ok(dir);
    }
    let dir = std::env::temp_dir().join(format!("bald-{uid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(error).with_context(|| format!("-run: cannot create {}", dir.display()));
        }
    }
    if !private(&dir) {
        bail!(
            "-run: {} is not a private directory usable by the dynamic loader",
            dir.display()
        );
    }
    Ok(dir)
}

#[cfg(unix)]
fn preload_directory(dir: &Path) -> bool {
    if dir
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(|b| b.is_ascii_whitespace() || *b == b':')
    {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
            return false;
        };
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: path is terminated; a successful call initializes stat.
        if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: the successful statvfs call initialized this value.
        return unsafe { stat.assume_init() }.f_flag & libc::ST_NOEXEC == 0;
    }
    #[cfg(not(target_os = "linux"))]
    true
}

#[cfg(all(test, unix))]
mod tests {
    use super::is_linker;
    use std::path::Path;

    #[test]
    fn linker_names_match_with_and_without_a_cross_prefix() {
        for name in [
            "ld",
            "/usr/bin/ld.bfd",
            "ld.gold",
            "ld.lld",
            "ld.mold",
            "/usr/bin/aarch64-linux-gnu-ld",
            "x86_64-linux-gnu-ld.bfd",
        ] {
            assert!(is_linker(Path::new(name)), "{name}");
        }
        for name in ["gcc", "lld", "old", "-ld", "ldd", "ld.so", "/usr/bin/gold"] {
            assert!(!is_linker(Path::new(name)), "{name}");
        }
    }
}
