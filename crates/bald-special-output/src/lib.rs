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

/// One link's redirected output: where the bytes belong, and the temporary
/// file the link writes instead. Owned by that link, so links in one process
/// each deliver their own.
pub struct Redirect {
    target: PathBuf,
    temporary: PathBuf,
    /// The target is `/dev/null`, which discards whatever is written to it.
    null: bool,
}

/// If `output` names an existing file that is neither regular nor a
/// directory, point the link at a temporary file instead and return where
/// the bytes belong. A redirected link keeps the relink cache off: the
/// cache proves reuse by the output's identity.
/// A symbolic link to a regular file is followed instead: the link writes
/// its target, whose replacement leaves the link itself in place, as GNU ld
/// writes through it.
pub fn redirect(output: &mut PathBuf) -> Option<Redirect> {
    if !is_special(output) {
        let (target, _) = follow_links(output);
        *output = target;
        return None;
    }
    // Unique among this process's links, which may start in one nanosecond.
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let name = match sequence {
        0 => format!("bald-output-{}-{nanos}", std::process::id()),
        n => format!("bald-output-{}-{nanos}-{n}", std::process::id()),
    };
    let temporary = std::env::temp_dir().join(name);
    let target = std::mem::replace(output, temporary.clone());
    let null = is_null(&target);
    Some(Redirect {
        target,
        temporary,
        null,
    })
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
/// So is a path whose links pass through `/proc` (`/dev/stdout`,
/// `/proc/self/fd/1`): it names a file this process holds open, which may
/// be regular (a shell's `> file`) but is the open file's, not a name's.
pub fn is_special(path: &Path) -> bool {
    follow_links(path).1
        || std::fs::metadata(path).is_ok_and(|metadata| !metadata.is_file() && !metadata.is_dir())
}

/// The path `path`'s symbolic links lead to, and whether they pass through
/// `/proc`, whose links are not followed: they name open files, not paths.
fn follow_links(path: &Path) -> (PathBuf, bool) {
    let mut path = path.to_owned();
    // The kernel's limit on links followed in one lookup.
    for _ in 0..40 {
        if !std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_symlink()) {
            break;
        }
        if path.starts_with("/proc") {
            return (path, true);
        }
        let Ok(target) = std::fs::read_link(&path) else {
            break;
        };
        path = match path.parent() {
            Some(parent) => parent.join(target),
            None => target,
        };
    }
    (path, false)
}

/// The existing file an output path names, to tell an input that is the
/// output itself: GNU ld refuses such a link ("input file 'a.o' is the same
/// as output file"), which would overwrite the input with the output. Like
/// GNU ld, which compares real paths, a hard link to an input is another
/// file: the output replaces its name, not the input.
pub struct OutputFile {
    canonical: PathBuf,
    /// The output's own file name and its target's: only an input with one
    /// of them can be the same file, so the rest are never looked up.
    names: [std::ffi::OsString; 2],
}

impl OutputFile {
    /// `None` when `output` does not exist yet.
    pub fn existing(output: &Path) -> Option<Self> {
        let canonical = std::fs::canonicalize(output).ok()?;
        let names = [
            output.file_name()?.to_owned(),
            canonical.file_name()?.to_owned(),
        ];
        Some(Self { canonical, names })
    }

    /// Whether `input` is this output file, through whatever symbolic links.
    pub fn is(&self, input: &Path) -> bool {
        input
            .file_name()
            .is_some_and(|name| self.names.iter().any(|output| output == name))
            && std::fs::canonicalize(input).is_ok_and(|input| input == self.canonical)
    }

    /// The error GNU ld reports for `input`, as the command line named it.
    pub fn error(input: &str) -> anyhow::Error {
        anyhow::anyhow!("input file '{input}' is the same as output file")
    }
}

impl Redirect {
    /// After a successful link: write the finished image through the
    /// original path — except to `/dev/null`, where the bytes would go
    /// nowhere. The caller then removes the temporary file with `discard`,
    /// once the link is reported done: freeing a large file's pages is not
    /// the build's to wait for.
    pub fn finish(&self) -> Result<()> {
        if self.null {
            return Ok(());
        }
        copy_into(&self.temporary, &self.target)
    }

    /// After a failed link, or once the bytes are delivered.
    pub fn discard(&self) {
        let _ = std::fs::remove_file(&self.temporary);
    }
}

/// Write the contents of `from` through the path `to`, truncating a regular
/// file it reaches, as GNU ld's `fopen("w")` does.
pub fn copy_into(from: &Path, to: &Path) -> Result<()> {
    let mut source = std::fs::File::open(from)
        .with_context(|| format!("cannot read linked output {}", from.display()))?;
    let mut sink = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(to)
        .with_context(|| format!("cannot open output {}", to.display()))?;
    std::io::copy(&mut source, &mut sink)
        .with_context(|| format!("cannot write output {}", to.display()))?;
    Ok(())
}
