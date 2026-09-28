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

/// Require the helper built with the test lane's llvm-config toolchain.
pub fn native_helper(binary: &Path) -> PathBuf {
    let path = std::env::var_os("BALD_TEST_LTO_ADAPTER")
        .map(PathBuf::from)
        .unwrap_or_else(|| binary.with_file_name(HELPER_FILE_NAME));
    assert!(
        path.is_file(),
        "missing native LTO helper {}: run scripts/build-lto-adapter.py with the matching llvm-config and --output, or set BALD_TEST_LTO_ADAPTER",
        path.display()
    );
    path
}

/// What `llvm-config <arg>` prints, trimmed.
pub fn llvm_config(arg: &str) -> String {
    let output = Command::new("llvm-config").arg(arg).output().unwrap();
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
        bin.join("LTO.dll")
    } else {
        PathBuf::from(llvm_config("--libdir")).join(if cfg!(target_os = "macos") {
            "libLTO.dylib"
        } else {
            "libLTO.so"
        })
    };
    (bin, lib)
}
