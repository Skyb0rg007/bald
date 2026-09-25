//! `--chroot DIR`: resolve every absolute path the link touches under DIR.
//!
//! This is mold's option, and like mold's it is not chroot(2): no privilege is
//! needed and nothing outside the linker changes. Paths keep their logical
//! (inside-the-root) spelling everywhere they are compared, recorded or
//! reported, and are rebased only at the moment the filesystem is asked about
//! them. That keeps `--sysroot`, `=`-prefixed names, linker-script INPUT
//! names and the `--dependency-file`/`--reproduce` records in one namespace.
//!
//! The root is process-global because files are read at every layer, from
//! the argument parser (linker and version scripts) to the input loader; it is
//! set once before any of them run, and an unset root costs one atomic load.

use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

static ROOT: OnceLock<PathBuf> = OnceLock::new();

/// Find `--chroot` on the expanded command line before anything is read, so
/// that it applies however late it appears. Like mold, the last one wins and
/// an empty value means no root.
pub fn prescan(argv: &[&str]) {
    let mut root = None;
    let mut words = argv.iter();
    while let Some(arg) = words.next() {
        // Most words are input paths; only an option can name the root.
        if !arg.starts_with('-') {
            continue;
        }
        match *arg {
            "--chroot" | "-chroot" => root = words.next().copied(),
            s => {
                if let Some(value) = s
                    .strip_prefix("--chroot=")
                    .or_else(|| s.strip_prefix("-chroot="))
                {
                    root = Some(value);
                }
            }
        }
    }
    if let Some(root) = root {
        install(root);
    }
}

/// Install the root. The first installation wins: `prescan` has already
/// chosen the command line's last value when the parser reaches an earlier one.
pub fn install(root: &str) {
    if !root.is_empty() {
        let _ = ROOT.set(PathBuf::from(root));
    }
}

pub fn root() -> Option<&'static Path> {
    ROOT.get().map(PathBuf::as_path)
}

/// Where the filesystem finds `path`: under the root when the path is
/// absolute, otherwise unchanged (relative names stay relative to the
/// working directory, as in mold).
#[inline]
pub fn resolve(path: &Path) -> Cow<'_, Path> {
    match ROOT.get() {
        Some(root) if path.has_root() => Cow::Owned(under(root, path)),
        _ => Cow::Borrowed(path),
    }
}

/// Rebase an absolute output path under the root in place.
pub fn rebase(path: &mut PathBuf) {
    if let Cow::Owned(rebased) = resolve(path) {
        *path = rebased;
    }
}

/// `root` + the lexically cleaned `path`: `..` stops at the root, as mold's
/// `path_clean` does, so a logical path cannot name a file above it.
fn under(root: &Path, path: &Path) -> PathBuf {
    let mut inside = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => inside.push(name),
            Component::ParentDir => {
                inside.pop();
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    root.join(inside)
}

#[cfg(test)]
mod tests {
    use super::under;
    use std::path::Path;

    #[test]
    fn absolute_paths_are_cleaned_under_the_root() {
        let root = Path::new("/sys-root");
        assert_eq!(
            under(root, Path::new("/usr/lib/../lib64/./crt1.o")),
            Path::new("/sys-root/usr/lib64/crt1.o")
        );
        assert_eq!(
            under(root, Path::new("/../../etc/passwd")),
            Path::new("/sys-root/etc/passwd")
        );
        assert_eq!(
            under(Path::new("../.."), Path::new("/a")),
            Path::new("../../a")
        );
    }
}
