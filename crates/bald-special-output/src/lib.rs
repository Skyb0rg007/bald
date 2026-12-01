//! Output paths that are not regular files: `-o /dev/null`, a FIFO, a
//! character device.
//!
//! bald writes through a memory mapping of a regular file and renames a
//! previous output aside first, which would replace `/dev/null` with a
//! regular file. So a non-regular output is linked into a private temporary
//! file whose bytes are then written through the named path.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// One link's redirected output: where the bytes belong, and the temporary
/// file the link writes instead. Owned by that link, so links in one process
/// each deliver their own.
pub struct Redirect {
    target: PathBuf,
    temporary: PathBuf,
    sink: Sink,
}

/// Where `finish` delivers the temporary file's bytes.
#[derive(Clone, Copy)]
enum Sink {
    /// The target is `/dev/null`, which discards whatever is written to it.
    Null,
    /// The output was `-`.
    Stdout,
    /// Written through the target path.
    Target,
}

/// Command-line spellings that name standard output.
#[inline]
pub fn names_stdout(path: &Path) -> bool {
    matches!(path.as_os_str().as_encoded_bytes(), b"-" | b"/dev/stdout" | b"/dev/fd/1" | b"/proc/self/fd/1")
}

/// If `output` names an existing file that is neither regular nor a
/// directory, point the link at a temporary file instead and return where
/// the bytes belong. A redirected link keeps the relink cache off: the
/// cache proves reuse by the output's identity.
/// A symbolic link to a regular file is replaced by the output like any
/// regular file, as GNU ld, gold, ld.lld and lld-link replace it. When
/// `follow` asks for GNU ld's open, a link to no file is followed: the link
/// writes the file it names and stays, and links that never end are an
/// error. Otherwise those links are replaced too, as ld.lld replaces them.
pub fn redirect(output: &mut PathBuf, follow: bool) -> Result<Option<Redirect>> {
    let stdout = output.as_os_str() == "-";
    let (target, special) = match follow_links(output) {
        Ok(found) => found,
        Err(error) if follow => return Err(error),
        Err(_) => (output.clone(), false),
    };
    if !stdout && !special && !is_special_file(output) {
        if follow && !std::fs::metadata(&target).is_ok_and(|metadata| metadata.is_file()) {
            *output = target;
        }
        return Ok(None);
    }
    // Unique among this process's links, which may start in one nanosecond.
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_nanos());
    let name = match sequence {
        0 => format!("bald-output-{}-{nanos}", std::process::id()),
        n => format!("bald-output-{}-{nanos}-{n}", std::process::id()),
    };
    let temporary = std::env::temp_dir().join(name);
    let target = std::mem::replace(output, temporary.clone());
    let sink = if is_null(&target) {
        Sink::Null
    } else if stdout {
        Sink::Stdout
    } else {
        Sink::Target
    };
    Ok(Some(Redirect { target, temporary, sink }))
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
    path.as_os_str() == "-" || follow_links(path).is_ok_and(|(_, special)| special) || is_special_file(path)
}

fn is_special_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| !metadata.is_file() && !metadata.is_dir())
}

/// The path `path`'s symbolic links lead to, and whether they pass through
/// `/proc`, whose links are not followed: they name open files, not paths.
/// A link found in `/proc` through another name (`/dev/fd/3`, where `/dev/fd`
/// is `/proc/self/fd`) counts too. Links that never end are an error, as
/// GNU ld's open of the output reports them.
fn follow_links(output: &Path) -> Result<(PathBuf, bool)> {
    let mut path = output.to_owned();
    // The kernel's limit on links followed in one lookup.
    for _ in 0..40 {
        if !std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_symlink()) {
            return Ok((path, false));
        }
        if in_proc(&path) {
            return Ok((path, true));
        }
        let Ok(target) = std::fs::read_link(&path) else {
            return Ok((path, false));
        };
        path = match path.parent() {
            Some(parent) => parent.join(target),
            None => target,
        };
    }
    anyhow::bail!("cannot open output file {}: Too many levels of symbolic links", output.display())
}

/// Whether the link `path` is in `/proc`, under whatever directory name.
fn in_proc(path: &Path) -> bool {
    path.starts_with("/proc")
        || path
            .parent()
            .and_then(|parent| std::fs::canonicalize(parent).ok())
            .is_some_and(|parent| parent.starts_with("/proc"))
}

/// The existing file an output path names, to tell an input that is the
/// output itself: GNU ld refuses such a link ("input file 'a.o' is the same
/// as output file"), which would overwrite the input with the output. Like
/// GNU ld, which compares real paths, a hard link to an input is another
/// file: the output replaces its name, not the input.
pub struct OutputFile {
    canonical: PathBuf,
    /// The output's own file name and its target's: an input named like
    /// neither is the output only through a symbolic link of its own.
    names: [std::ffi::OsString; 2],
    /// The output's device and inode, which an opened input is compared
    /// with: its `fstat` costs no path walk.
    #[cfg(unix)]
    identity: (u64, u64),
}

impl OutputFile {
    /// `None` when `output` does not exist yet.
    pub fn existing(output: &Path) -> Option<Self> {
        let canonical = std::fs::canonicalize(output).ok()?;
        let names = [output.file_name()?.to_owned(), canonical.file_name()?.to_owned()];
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = std::fs::metadata(&canonical).ok()?;
            (metadata.dev(), metadata.ino())
        };
        Some(Self {
            canonical,
            names,
            #[cfg(unix)]
            identity,
        })
    }

    /// Whether `input` is this output file, through whatever symbolic links.
    /// Each call resolves the whole path: for the few inputs a script or
    /// --just-symbols names.
    pub fn is(&self, input: &Path) -> bool {
        std::fs::canonicalize(input).is_ok_and(|input| input == self.canonical)
    }

    /// `is` for an input named like the output, which needs no lookup to
    /// rule the rest out: a command line's thousands of inputs are checked
    /// again, through symbolic links of other names, as they are opened.
    pub fn is_named_like(&self, input: &Path) -> bool {
        #[cfg(unix)]
        {
            let bytes = input.as_os_str().as_encoded_bytes();
            // Ordinary file names need only a suffix and separator check.
            // Keep Path's component rules for trailing slashes and dots.
            if bytes.last().is_some_and(|last| !matches!(last, b'/' | b'.')) {
                return self.names.iter().any(|name| {
                    let name = name.as_encoded_bytes();
                    bytes.ends_with(name)
                        && (bytes.len() == name.len() || bytes.get(bytes.len() - name.len() - 1) == Some(&b'/'))
                }) && self.is(input);
            }
        }
        input.file_name().is_some_and(|name| self.names.iter().any(|output| output == name)) && self.is(input)
    }

    /// The same-output test when the caller already has a path identity.
    pub fn is_metadata(&self, input: &Path, metadata: &std::fs::Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            (metadata.dev(), metadata.ino()) == self.identity && self.is(input)
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            self.is_named_like(input)
        }
    }

    /// Whether the open `file`, the input found at `input`, is this output
    /// file. Its identity rules out every other file without a path lookup
    /// (`metadata` when the caller has it, else one `fstat`); the real path
    /// then tells a hard link, which is another file to GNU ld.
    pub fn is_opened(&self, input: &Path, file: &std::fs::File, metadata: Option<&std::fs::Metadata>) -> bool {
        #[cfg(unix)]
        {
            let fetched;
            let metadata = match metadata {
                Some(metadata) => metadata,
                None => match file.metadata() {
                    Ok(metadata) => {
                        fetched = metadata;
                        &fetched
                    }
                    Err(_) => return false,
                },
            };
            self.is_metadata(input, metadata)
        }
        #[cfg(not(unix))]
        {
            let _ = (file, metadata);
            self.is_named_like(input)
        }
    }

    /// The error GNU ld reports for `input`, as the command line named it:
    /// the invocation's fault, wherever the link finds it.
    pub fn error(input: &str) -> anyhow::Error {
        let message = format!("input file '{input}' is the same as output file");
        bald_error::categorize(
            bald_error_core::ErrorKind::InvalidInvocation,
            anyhow::Error::new(InputIsOutput).context(message),
        )
        .into_anyhow()
    }
}

impl Redirect {
    /// After a successful link: write the finished image through the
    /// original path — except to `/dev/null`, where the bytes would go
    /// nowhere. The caller then removes the temporary file with `discard`,
    /// once the link is reported done: freeing a large file's pages is not
    /// the build's to wait for.
    /// An `executable` image that reaches a regular file (`/dev/fd/3` of a
    /// shell's `3>f`) makes it executable as GNU ld does: the execute bits
    /// the umask allows are added to its mode.
    pub fn finish(&self, executable: bool) -> Result<()> {
        match self.sink {
            Sink::Null => return Ok(()),
            Sink::Stdout => {
                let mut source = std::fs::File::open(&self.temporary).context("cannot read linked stdout output")?;
                std::io::copy(&mut source, &mut std::io::stdout().lock())
                    .context("cannot write linked output to stdout")?;
                return Ok(());
            }
            Sink::Target => {}
        }
        let sink = write_through(&self.temporary, &self.target)?;
        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt as _;
            // Best effort, as GNU ld's chmod is.
            if let Ok(metadata) = sink.metadata()
                && metadata.is_file()
            {
                let mode = metadata.permissions().mode();
                let mode = (mode | (0o111 & !bald_output_stage::umask())) & 0o777;
                let _ = sink.set_permissions(std::fs::Permissions::from_mode(mode));
            }
        }
        #[cfg(not(unix))]
        let _ = (sink, executable);
        Ok(())
    }

    /// After a failed link, or once the bytes are delivered.
    pub fn discard(&self) {
        let _ = std::fs::remove_file(&self.temporary);
    }
}

/// Write the contents of `from` through the path `to`, truncating a regular
/// file it reaches, as GNU ld's `fopen("w")` does.
pub fn copy_into(from: &Path, to: &Path) -> Result<()> {
    if to.as_os_str() == "-" {
        let mut source = std::fs::File::open(from).context("cannot read linked stdout output")?;
        std::io::copy(&mut source, &mut std::io::stdout().lock()).context("cannot write linked output to stdout")?;
        return Ok(());
    }
    write_through(from, to).map(drop)
}

fn write_through(from: &Path, to: &Path) -> Result<std::fs::File> {
    let mut source =
        std::fs::File::open(from).with_context(|| format!("cannot read linked output {}", from.display()))?;
    let mut sink = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(to)
        .with_context(|| format!("cannot open output {}", to.display()))?;
    std::io::copy(&mut source, &mut sink).with_context(|| format!("cannot write output {}", to.display()))?;
    Ok(sink)
}

/// A failed link must never remove the input refused as its output.
#[derive(Debug)]
struct InputIsOutput;
pub fn artifact_overwrites_input(output: &Path, input: &Path) -> anyhow::Error {
    bald_error::categorize(
        bald_error_core::ErrorKind::InvalidInvocation,
        anyhow::Error::new(InputIsOutput).context(format!(
            "output artifact {} would replace input {}",
            output.display(),
            input.display()
        )),
    )
    .into_anyhow()
}
impl std::fmt::Display for InputIsOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the input must be preserved")
    }
}
impl std::error::Error for InputIsOutput {}
pub fn input_is_output(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if error.is::<InputIsOutput>() {
            return true;
        }
        match error.source() {
            Some(source) => error = source,
            None => return false,
        }
    }
}
