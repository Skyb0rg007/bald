//! Find an installed development SDK without downloading or provisioning tools.
use anyhow::{Context, Result, bail, ensure};
use std::{ffi::OsString, path::PathBuf, process::Command};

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
    bail!("no LLVM development SDK found; set LLVM_CONFIG=/path/to/llvm-config")
}

pub fn library(program: &OsString) -> Result<PathBuf> {
    let (directory, name) = if cfg!(windows) {
        ("--bindir", "LTO.dll")
    } else if cfg!(target_os = "macos") {
        ("--libdir", "libLTO.dylib")
    } else {
        ("--libdir", "libLTO.so")
    };
    let path = PathBuf::from(query(program, &[directory])?).join(name);
    ensure!(path.is_file(), "the SDK must supply {}", path.display());
    Ok(path.canonicalize()?)
}

pub fn prerequisites() -> &'static str {
    "Install a shared LLVM development SDK and C++17 compiler before running Cargo.\n\
     Linux (Debian/Ubuntu): sudo apt-get install clang llvm-dev\n\
     macOS: brew install llvm\n\
     Windows: run scripts/setup-windows.ps1 (builds the shared PE LLVM SDK),\n\
     then load scripts/windows-env.ps1. The standard LLVM installer alone is insufficient.\n\
     Set LLVM_CONFIG to the SDK's llvm-config and CXX to its C++ compiler if needed."
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_empty_sdk_search_reports_the_missing_sdk() {
        assert!(
            super::find_from(Vec::new())
                .unwrap_err()
                .to_string()
                .contains("no LLVM development SDK found")
        );
    }
}
