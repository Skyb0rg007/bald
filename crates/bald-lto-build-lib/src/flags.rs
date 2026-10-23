//! The SDK's C++ ABI selects linker flags, independently of Rust's host ABI.
use crate::sdk;
use anyhow::{Context, Result};
use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

pub fn compiler(program: &OsStr) -> Result<Vec<OsString>> {
    let program = program.to_owned();
    let query = |args: &[&str]| sdk::query(&program, args);
    let host = query(&["--host-target"])?;
    let windows = host.contains("windows") || host.contains("mingw") || host.ends_with("win32");
    let mingw = host.contains("gnu") || host.contains("mingw");
    if windows && !mingw {
        let libdir = PathBuf::from(query(&["--libdir"])?);
        let mut flags: Vec<OsString> = vec![
            format!("-I{}", query(&["--includedir"])?).into(),
            "-D__STDC_CONSTANT_MACROS".into(),
            "-D__STDC_FORMAT_MACROS".into(),
            "-D__STDC_LIMIT_MACROS".into(),
            "-fms-runtime-lib=dll".into(),
            "-Xclang".into(),
            "-fno-dllexport-inlines".into(),
            "-Xlinker".into(),
            "/nodefaultlib:libcmt".into(),
        ];
        for name in
            query(&["--libnames", "--link-shared", "lto", "all-targets"])?.split_whitespace()
        {
            flags.push(libdir.join(Path::new(name).with_extension("lib")).into());
        }
        flags.extend(
            query(&["--system-libs"])?
                .split_whitespace()
                .map(Into::into),
        );
        return Ok(flags);
    }
    let mut arguments = vec![
        "--cxxflags",
        "--ldflags",
        "--system-libs",
        "--libs",
        "--link-shared",
        "lto",
        "all-targets",
    ];
    if windows && query(&["--quote-paths", "--version"]).is_ok() {
        arguments.insert(0, "--quote-paths");
    }
    let text = query(&arguments)?;
    let mut flags: Vec<OsString> = shlex::split(&text)
        .context("llvm-config returned malformed shell quoting")?
        .into_iter()
        .map(Into::into)
        .collect();
    // ELF/Mach-O helpers can locate their shared LLVM without PATH. The
    // Windows loader uses the selected SDK's bin directory instead.
    if !windows {
        flags.extend([
            "-Xlinker".into(),
            "-rpath".into(),
            "-Xlinker".into(),
            query(&["--libdir"])?.into(),
        ]);
        if host.contains("apple") {
            flags.push("-Wl,-headerpad_max_install_names".into());
        }
    }
    Ok(flags)
}

/// MinGW Clang cannot resolve quoted includes relative to verbatim paths
/// returned by Rust's Windows canonicalize. Keep ordinary drive/UNC paths at
/// the external compiler boundary; Rust retains the canonical originals.
pub(crate) fn path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let mut parts = path.components();
        if let Some(Component::Prefix(prefix)) = parts.next() {
            let root = match prefix.kind() {
                Prefix::VerbatimDisk(drive) => {
                    Some(PathBuf::from(format!("{}:\\", char::from(drive))))
                }
                Prefix::VerbatimUNC(server, share) => {
                    Some(Path::new(r"\\").join(server).join(share))
                }
                _ => None,
            };
            if let Some(mut root) = root {
                // A drive prefix is followed by RootDir; the root above
                // already contains it, and pushing it would reset UNC roots.
                root.extend(parts.filter(|part| !matches!(part, Component::RootDir)));
                return root;
            }
        }
    }
    path.to_owned()
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn compiler_paths_support_drive_and_network_prefixes() {
        for (input, expected) in [
            (
                r"\\?\C:\SDK with spaces\adapter\main.cpp",
                r"C:\SDK with spaces\adapter\main.cpp",
            ),
            (
                r"\\?\UNC\server\SDK share\main.cpp",
                r"\\server\SDK share\main.cpp",
            ),
        ] {
            assert_eq!(
                super::path(std::path::Path::new(input)),
                std::path::Path::new(expected)
            );
        }
    }
}
