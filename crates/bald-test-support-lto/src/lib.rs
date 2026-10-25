//! Native LTO test support: the LLVM toolchain, and the shared helper bald
//! loads beside libLTO, built on demand into the target directory.

pub mod audit;
pub mod helper;
pub mod newer;

use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
    time::SystemTime,
};

/// Ignore pruning timestamps; retain bytes and write times to distinguish hits
/// from a backend rerun. Native helpers namespace entries by compiler/options.
pub fn cache_snapshot(path: &Path) -> BTreeMap<OsString, (SystemTime, Vec<u8>)> {
    let mut result = BTreeMap::new();
    for entry in std::fs::read_dir(path).unwrap().map(Result::unwrap) {
        if entry.file_type().unwrap().is_dir() {
            for (name, value) in cache_snapshot(&entry.path()) {
                result.insert(
                    Path::new(&entry.file_name()).join(name).into_os_string(),
                    value,
                );
            }
        } else if entry
            .file_name()
            .to_string_lossy()
            .starts_with("llvmcache-")
        {
            result.insert(
                entry.file_name(),
                (
                    entry.metadata().unwrap().modified().unwrap(),
                    std::fs::read(entry.path()).unwrap(),
                ),
            );
        }
    }
    result
}

/// The native LTO helper's file name on this host.
pub const HELPER_FILE_NAME: &str = if cfg!(windows) {
    "bald-lto.dll"
} else if cfg!(target_os = "macos") {
    "libbald-lto.dylib"
} else {
    "libbald-lto.so"
};

/// What `llvm-config <arg>` prints, trimmed.
pub fn llvm_config(arg: &str) -> String {
    let program = llvm_config_program().expect("no llvm-config on PATH");
    let output = Command::new(program).arg(arg).output().unwrap();
    assert!(
        output.status.success(),
        "llvm-config {arg}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// The llvm-config toolchain's bin directory and its libLTO.
pub fn llvm_toolchain() -> (PathBuf, PathBuf) {
    let bin = PathBuf::from(llvm_config("--bindir"));
    let lib = if cfg!(windows) {
        ["LTO.dll", "libLTO.dll"]
            .iter()
            .map(|name| bin.join(name))
            .find(|path| path.is_file())
            .expect("SDK has neither LTO.dll nor libLTO.dll")
    } else {
        PathBuf::from(llvm_config("--libdir")).join(if cfg!(target_os = "macos") {
            "libLTO.dylib"
        } else {
            "libLTO.so"
        })
    };
    (bin, lib)
}

/// The `llvm-config` the test lane uses: `$LLVM_CONFIG`, else `llvm-config`,
/// else the newest versioned `llvm-config-N` on PATH, then Homebrew's
/// standard keg-only LLVM locations on macOS.
pub fn llvm_config_program() -> Option<OsString> {
    let runs = |program: &OsString| {
        Command::new(program)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    };
    std::env::var_os("LLVM_CONFIG")
        .into_iter()
        .chain(std::iter::once("llvm-config".into()))
        .chain(
            (14..=30)
                .rev()
                .map(|major| format!("llvm-config-{major}").into()),
        )
        .chain(
            [
                "/opt/homebrew/opt/llvm/bin/llvm-config",
                "/usr/local/opt/llvm/bin/llvm-config",
            ]
            .into_iter()
            .filter(|_| cfg!(target_os = "macos"))
            .map(OsString::from),
        )
        .find(runs)
}
