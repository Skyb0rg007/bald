//! `--chroot DIR`: resolve every absolute path the link touches under DIR.
//!
//! This is mold's option, and like mold's it is not chroot(2): no privilege is
//! needed and nothing outside the linker changes. Paths keep their logical
//! (inside-the-root) spelling everywhere they are compared, recorded or
//! reported, and are rebased only at the moment the filesystem is asked about
//! them. That keeps `--sysroot`, `=`-prefixed names, linker-script INPUT
//! names and the `--dependency-file`/`--reproduce` records in one namespace.
//!
//! The root belongs to one link. Files are read at every layer, from the
//! argument parser (linker and version scripts) to the input loader, so the
//! parser finds the root before reading anything, keeps it in its state and
//! in `CommonArgs`, and the input layer carries it in its context. A link
//! without a root pays one `Option` test per lookup.

use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};

/// Find `--chroot` on the expanded command line before anything is read, so
/// that it applies however late it appears. Like mold, the last one wins and
/// an empty value means no root.
pub fn prescan<'a>(argv: impl IntoIterator<Item = &'a str>) -> Option<PathBuf> {
    let mut root = None;
    let mut words = argv.into_iter();
    while let Some(arg) = words.next() {
        // Most words are input paths; only an option can name the root.
        if !arg.starts_with('-') {
            continue;
        }
        match arg {
            "--" => break,
            "--chroot" | "-chroot" => root = words.next(),
            s => {
                if let Some(value) = s.strip_prefix("--chroot=").or_else(|| s.strip_prefix("-chroot=")) {
                    root = Some(value);
                }
            }
        }
    }
    root.filter(|root| !root.is_empty()).map(PathBuf::from)
}

/// Where the filesystem finds `path` in a link rooted at `root`: under the
/// root when the path is absolute, otherwise unchanged (relative names stay
/// relative to the working directory, as in mold).
#[inline]
pub fn resolve<'p>(root: Option<&Path>, path: &'p Path) -> Cow<'p, Path> {
    match root {
        Some(root) if path.has_root() => Cow::Owned(under(root, path)),
        _ => Cow::Borrowed(path),
    }
}

/// Rebase an absolute output path under `root` in place.
pub fn rebase(root: Option<&Path>, path: &mut PathBuf) {
    if let Cow::Owned(rebased) = resolve(root, path) {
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
            Component::Prefix(prefix) => {
                for name in prefix_names(prefix) {
                    inside.push(name);
                }
            }
            Component::CurDir | Component::RootDir => {}
        }
    }
    root.join(inside)
}

/// The directories a Windows path prefix becomes inside a root, as lld's
/// `relativeToRoot` spells them for `--reproduce`: `C:` is `C`, and
/// `\\server\share` is `server/share`. A `:` cannot name an NTFS directory.
pub fn prefix_names(prefix: std::path::PrefixComponent<'_>) -> Vec<std::ffi::OsString> {
    use std::path::Prefix;
    let drive = |letter: u8| vec![std::ffi::OsString::from(char::from(letter).to_string())];
    match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => drive(letter),
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => vec![server.to_owned(), share.to_owned()],
        Prefix::Verbatim(name) | Prefix::DeviceNS(name) => vec![name.to_owned()],
    }
}

#[cfg(test)]
mod tests {
    use super::{prescan, under};
    use std::path::Path;

    #[test]
    fn the_last_root_wins_and_an_empty_one_means_none() {
        let root = prescan(["a.o", "--chroot", "/x", "-chroot=/y"]);
        assert_eq!(root.as_deref(), Some(Path::new("/y")));
        assert_eq!(prescan(["--chroot=/x", "--chroot="]), None);
        assert_eq!(prescan(["a.o"]), None);
    }

    #[test]
    fn option_separator_keeps_following_file_names_literal() {
        assert_eq!(prescan(["--", "--chroot=/wrong"]), None);
        assert_eq!(prescan(["--", "-chroot", "/wrong"]), None);
        assert_eq!(prescan(["--chroot=/root", "--", "--chroot=/wrong"]), Some(Path::new("/root").to_path_buf()));
    }

    #[test]
    fn absolute_paths_are_cleaned_under_the_root() {
        let root = Path::new("/sys-root");
        assert_eq!(under(root, Path::new("/usr/lib/../lib64/./crt1.o")), Path::new("/sys-root/usr/lib64/crt1.o"));
        assert_eq!(under(root, Path::new("/../../etc/passwd")), Path::new("/sys-root/etc/passwd"));
        assert_eq!(under(Path::new("../.."), Path::new("/a")), Path::new("../../a"));
    }
}
