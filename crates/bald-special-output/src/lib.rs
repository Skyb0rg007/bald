//! Output paths that are not regular files: `-o /dev/null`, a FIFO, a
//! character device.
//!
//! bald writes its output through a memory mapping of a regular file and
//! renames a previous output aside first. Done to `/dev/null` that replaces
//! the system's device node with a regular file, which breaks everything else
//! on the machine that reads it. Build systems link to `-o /dev/null` to probe
//! the toolchain, and GNU ld and mold both write through such a path. So a
//! non-regular output is linked into a private temporary file and its bytes
//! are then written through the path the command line named, leaving the
//! node itself alone.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

struct Redirect {
    target: PathBuf,
    temporary: PathBuf,
    /// The target is `/dev/null`, which discards whatever is written to it.
    null: bool,
}

static REDIRECT: OnceLock<Redirect> = OnceLock::new();

/// If `output` names an existing file that is neither regular nor a
/// directory, point the link at a temporary file instead and remember where
/// the bytes belong.
pub fn redirect(output: &mut PathBuf) {
    if !is_special(output) {
        return;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let temporary =
        std::env::temp_dir().join(format!("bald-output-{}-{nanos}", std::process::id()));
    let target = std::mem::replace(output, temporary.clone());
    let null = is_null(&target);
    let _ = REDIRECT.set(Redirect {
        target,
        temporary,
        null,
    });
}

/// `/dev/null` itself, under whatever name: the same device node.
#[cfg(unix)]
fn is_null(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (std::fs::metadata(path), std::fs::metadata("/dev/null")) {
        (Ok(path), Ok(null)) => (path.dev(), path.ino()) == (null.dev(), null.ino()),
        _ => false,
    }
}

#[cfg(not(unix))]
fn is_null(_: &Path) -> bool {
    false
}

/// An existing path that is neither a regular file nor a directory: a
/// device, FIFO or socket, which must be written through, never replaced.
pub fn is_special(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| !metadata.is_file() && !metadata.is_dir())
}

/// Whether this link writes through a temporary file: the relink cache,
/// which proves reuse by the output's identity, stays off.
pub fn redirected() -> bool {
    REDIRECT.get().is_some()
}

/// After a successful link: write the finished image through the original
/// path — except to `/dev/null`, where the bytes would go nowhere. The
/// caller then removes the temporary file with `discard`, once the link is
/// reported done: freeing a large file's pages is not the build's to wait
/// for.
pub fn finish() -> Result<()> {
    match REDIRECT.get() {
        Some(redirect) if !redirect.null => copy_into(&redirect.temporary, &redirect.target),
        _ => Ok(()),
    }
}

/// After a failed link, or once the bytes are delivered.
pub fn discard() {
    if let Some(redirect) = REDIRECT.get() {
        let _ = std::fs::remove_file(&redirect.temporary);
    }
}

/// Write the contents of `from` through the path `to`.
pub fn copy_into(from: &Path, to: &Path) -> Result<()> {
    let mut source = std::fs::File::open(from)
        .with_context(|| format!("cannot read linked output {}", from.display()))?;
    let mut sink = std::fs::OpenOptions::new()
        .write(true)
        .open(to)
        .with_context(|| format!("cannot open output {}", to.display()))?;
    std::io::copy(&mut source, &mut sink)
        .with_context(|| format!("cannot write output {}", to.display()))?;
    Ok(())
}
