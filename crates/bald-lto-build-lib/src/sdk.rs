//! Find an installed development SDK without downloading or provisioning tools.
use anyhow::{Context, Result, bail, ensure};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug)]
pub struct MissingSdk;

impl std::fmt::Display for MissingSdk {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("LLVM development files were not found.")
    }
}

impl std::error::Error for MissingSdk {}

pub fn query(program: &OsString, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("cannot run {program:?}"))?;
    ensure!(
        output.status.success(),
        "{program:?} {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub fn find() -> Result<OsString> {
    // An explicit selection must never silently fall back to another SDK.
    if let Some(program) = std::env::var_os("LLVM_CONFIG") {
        query(&program, &["--version"])?;
        return Ok(program);
    }
    let mut candidates = Vec::new();
    if let Some(root) = std::env::var_os("BALD_PE_LTO_SDK") {
        candidates.push(
            PathBuf::from(root)
                .join("install/bin/llvm-config.exe")
                .into_os_string(),
        );
    }
    candidates.push("llvm-config".into());
    candidates.extend(
        (14..=30)
            .rev()
            .map(|major| format!("llvm-config-{major}").into()),
    );
    candidates.extend([
        "/opt/homebrew/opt/llvm/bin/llvm-config".into(),
        "/usr/local/opt/llvm/bin/llvm-config".into(),
    ]);
    find_from(candidates)
}

fn find_from(candidates: Vec<OsString>) -> Result<OsString> {
    if let Some(program) = candidates
        .into_iter()
        .find(|program| query(program, &["--version"]).is_ok())
    {
        return Ok(program);
    }
    bail!(MissingSdk)
}

pub fn library(program: &OsString) -> Result<PathBuf> {
    let (directory, names): (_, &[&str]) = if cfg!(windows) {
        ("--bindir", &["LTO.dll", "libLTO.dll"])
    } else if cfg!(target_os = "macos") {
        ("--libdir", &["libLTO.dylib"])
    } else {
        ("--libdir", &["libLTO.so"])
    };
    let directory = PathBuf::from(query(program, &[directory])?);
    for name in names {
        let path = directory.join(name);
        if path.is_file() {
            return Ok(path.canonicalize()?);
        }
    }
    bail!(
        "the SDK must supply {} in {}",
        names.join(" or "),
        directory.display()
    )
}

pub fn prerequisites() -> String {
    let installation = match std::env::consts::OS {
        "windows" => concat!(
            "1. Install MSYS2: https://www.msys2.org/\n\n",
            "2. Open the “MSYS2 CLANG64” terminal and run:\n",
            "   pacman -S --needed mingw-w64-clang-x86_64-clang mingw-w64-clang-x86_64-llvm\n\n",
            "3. In PowerShell, run:\n",
            "   $env:LLVM_CONFIG = 'C:/msys64/clang64/bin/llvm-config.exe'\n",
            "   Adjust this path if you installed MSYS2 elsewhere.",
        ),
        "macos" => "Install the LLVM SDK with Homebrew: brew install llvm",
        "linux" => {
            "Install your distribution's LLVM development and Clang packages.\n\
             On Debian/Ubuntu: sudo apt-get install clang llvm-dev"
        }
        _ => "Install LLVM's development headers, shared libraries and a C++17 compiler.",
    };
    format!(
        "{installation}\n\nThen retry your Cargo command.\n\n\
         To install without LTO, add --no-default-features to your Cargo command."
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_empty_sdk_search_reports_the_missing_sdk() {
        assert!(
            super::find_from(Vec::new())
                .unwrap_err()
                .to_string()
                .contains("LLVM development files were not found.")
        );
    }
}

/// The C++ compiler of the LLVM installation whose `llvm-config` is
/// `config`, if it can build the helper for LLVM `release`; otherwise why
/// not, any failing query included, for the link's error to say.
pub fn toolchain(config: &Path, release: &str, major: u32) -> std::result::Result<PathBuf, String> {
    let exe = std::env::consts::EXE_SUFFIX;
    let program = config.as_os_str().to_owned();
    let query =
        |args: &[&str]| crate::sdk::query(&program, args).map_err(|error| format!("{error:#}"));
    let reported = query(&["--version"])?;
    if reported != release {
        return Err(format!(
            "{} is LLVM {reported}, not {release}",
            config.display()
        ));
    }
    let header = PathBuf::from(query(&["--includedir"])?).join("llvm/LTO/LTO.h");
    if !header.is_file() {
        return Err(format!(
            "{} is missing (on Debian and Ubuntu, install llvm-{major}-dev)",
            header.display()
        ));
    }
    if query(&["--shared-mode", "lto", "all-targets"])? != "shared" {
        return Err(format!("LLVM {release} is not built as a shared library"));
    }
    let cxx = PathBuf::from(query(&["--bindir"])?).join(format!("clang++{exe}"));
    if !cxx.is_file() {
        return Err(format!(
            "{} is missing (on Debian and Ubuntu, install clang-{major})",
            cxx.display()
        ));
    }
    Ok(cxx)
}

#[cfg(all(test, unix))]
mod toolchain_tests {
    use super::toolchain;
    use std::os::unix::fs::PermissionsExt;

    /// An llvm-config that reports LLVM 23.1.4, with `include` (holding
    /// LTO.h) and `bin` (holding clang++) under `root`, and fails the
    /// query `failing` names.
    fn fake(root: &std::path::Path, failing: &str) -> std::path::PathBuf {
        for dir in ["include/llvm/LTO", "bin"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("include/llvm/LTO/LTO.h"), "").unwrap();
        std::fs::write(root.join("bin/clang++"), "").unwrap();
        let config = root.join("bin/llvm-config");
        let root = root.display();
        std::fs::write(
            &config,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"{failing}\" ]; then echo \"$1 broke\" >&2; exit 1; fi\n\
                 case $1 in\n\
                 --version) echo 23.1.4 ;;\n\
                 --includedir) echo {root}/include ;;\n\
                 --shared-mode) echo shared ;;\n\
                 --bindir) echo {root}/bin ;;\n\
                 esac\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).unwrap();
        config
    }

    /// A failing llvm-config query says why bald cannot build the helper,
    /// as the other reasons do, rather than ending the link with its error.
    #[test]
    fn a_failing_llvm_config_query_is_a_reason_not_an_error() {
        let root = tempfile::tempdir().unwrap();
        let config = fake(root.path(), "none");
        assert_eq!(
            toolchain(&config, "23.1.4", 23),
            Ok(root.path().join("bin/clang++"))
        );
        for failing in ["--version", "--includedir", "--shared-mode", "--bindir"] {
            let root = tempfile::tempdir().unwrap();
            let config = fake(root.path(), failing);
            let why = toolchain(&config, "23.1.4", 23).unwrap_err();
            assert!(
                why.contains(&format!("{failing} broke")),
                "{failing}: {why}"
            );
        }
    }
}
