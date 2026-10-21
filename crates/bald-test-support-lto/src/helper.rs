//! The native LTO helper, built on demand.
//!
//! Cargo does not build the helper: it is C++ compiled against a shared LLVM
//! SDK. The first test binary that needs it runs the bald-lto-build Rust tool
//! into the profile directory beside `bald` (where bald's own discovery
//! looks), holding a lock so parallel test binaries build it once. A stamp
//! of the toolchain and the adapter sources makes later runs reuse it.
//!
//! Without an LLVM toolchain the callers skip, loudly, unless
//! `BALD_REQUIRE_NATIVE_LTO` is set; a helper that fails to build always
//! fails the test.

use crate::llvm_config_program;
use std::{
    ffi::OsStr,
    fs::File,
    hash::{DefaultHasher, Hash, Hasher},
    path::{Path, PathBuf},
    process::Command,
};

/// The helper the test lane's `llvm-config` builds, for a test that loads
/// it with that toolchain's libLTO. `BALD_TEST_LTO_ADAPTER` names a prebuilt
/// one instead. `None` after printing why the test skips.
pub fn native_helper(binary: &Path) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("BALD_TEST_LTO_ADAPTER").map(PathBuf::from) {
        assert!(
            path.is_file(),
            "BALD_TEST_LTO_ADAPTER names a missing helper: {}",
            path.display()
        );
        return Some(path);
    }
    let Some(program) = llvm_config_program() else {
        return skip("no llvm-config on PATH (install llvm-dev, or set LLVM_CONFIG)");
    };
    build(binary, &program)
}

/// Make sure bald finds a helper for `library` (a libLTO) when it runs as
/// `binary`: one installed beside libLTO, or one built with the
/// `llvm-config` of libLTO's own installation into `binary`'s directory.
/// Returns `false` after printing why the test skips.
pub fn helper_for_library(binary: &Path, library: &Path) -> bool {
    let Some(lib_dir) = library.parent() else {
        return skip("libLTO has no directory").is_some();
    };
    let bin_dir = lib_dir.join("../bin");
    let installed = [lib_dir, bin_dir.as_path()].iter().any(|dir| {
        std::fs::read_dir(dir).is_ok_and(|entries| {
            entries.filter_map(Result::ok).any(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.starts_with(HELPER_STEM) || name.starts_with(&format!("lib{HELPER_STEM}"))
            })
        })
    });
    if installed {
        return true;
    }
    let own = bin_dir.join(format!("llvm-config{}", std::env::consts::EXE_SUFFIX));
    if own.is_file() {
        return build(binary, own.as_os_str()).is_some();
    }
    native_helper(binary).is_some()
}

const HELPER_STEM: &str = "bald-lto";

fn skip(why: &str) -> Option<PathBuf> {
    assert!(
        std::env::var_os("BALD_REQUIRE_NATIVE_LTO").is_none(),
        "BALD_REQUIRE_NATIVE_LTO is set but the native LTO helper cannot be built: {why}"
    );
    eprintln!(
        "skipping: native LTO helper unavailable: {why}; build it with \
         cargo run --locked -p bald-lto-build -- --install-dir <target>/<profile>, or set BALD_TEST_LTO_ADAPTER"
    );
    None
}

fn config(program: &OsStr, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Build (or reuse) `<profile>/<lib>bald-lto-<major><ext>` for `program`.
fn build(binary: &Path, program: &OsStr) -> Option<PathBuf> {
    let shown = Path::new(program).display().to_string();
    let Some(version) = config(program, &["--version"]) else {
        return skip(&format!("{shown} --version failed"));
    };
    if config(program, &["--shared-mode", "lto", "all-targets"]).as_deref() != Some("shared") {
        return skip(&format!(
            "{shown} (LLVM {version}) is not a shared LLVM SDK, which the helper needs"
        ));
    }
    let major = version.split('.').next().unwrap_or(&version);
    let (prefix, suffix) = if cfg!(windows) {
        ("", ".dll")
    } else if cfg!(target_os = "macos") {
        ("lib", ".dylib")
    } else {
        ("lib", ".so")
    };
    let dir = binary.parent().expect("bald lives in a profile directory");
    let helper = dir.join(format!("{prefix}{HELPER_STEM}-{major}{suffix}"));
    let stamp_path = helper.with_extension("stamp");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let stamp = stamp(&root, program, &version);

    let lock = File::create(dir.join(".bald-lto-helper.lock")).unwrap();
    lock.lock().unwrap();
    if helper.is_file() && std::fs::read_to_string(&stamp_path).is_ok_and(|s| s == stamp) {
        return Some(helper);
    }
    eprintln!(
        "building the native LTO helper {} with {shown} (LLVM {version})",
        helper.display()
    );
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["run", "--quiet", "--locked", "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .args(["-p", "bald-lto-build", "--"])
        .arg("--llvm-config")
        .arg(program)
        .arg("--install-dir")
        .arg(dir)
        .output()
        .unwrap();
    assert!(
        output.status.success() && helper.is_file(),
        "bald-lto-build --llvm-config {shown} --install-dir {} failed:\n{}{}",
        dir.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::write(&stamp_path, stamp).unwrap();
    Some(helper)
}

/// What the helper was built from: the toolchain, the Rust build tool, and the
/// adapter sources.
fn stamp(root: &Path, program: &OsStr, version: &str) -> String {
    let mut hasher = DefaultHasher::new();
    let mut files = vec![
        root.join("Cargo.lock"),
        root.join("crates/bald-lto-build/Cargo.toml"),
        root.join("crates/bald-lto-build-lib/Cargo.toml"),
    ];
    for directory in [
        "crates/bald-lto-build/src",
        "crates/bald-lto-build-lib/src",
        "crates/bald-llvm-lto/adapter",
    ] {
        files.extend(
            std::fs::read_dir(root.join(directory))
                .unwrap()
                .map(|entry| entry.unwrap().path()),
        );
    }
    files.sort();
    for file in files {
        file.strip_prefix(root).unwrap().hash(&mut hasher);
        std::fs::read(&file).unwrap().hash(&mut hasher);
    }
    let prefix = config(program, &["--prefix"]).unwrap_or_default();
    format!("LLVM {version} at {prefix}: {:016x}\n", hasher.finish())
}
