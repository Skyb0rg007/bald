use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};
use tempfile::TempDir;

struct Sdk {
    dir: TempDir,
    config: PathBuf,
    helper: PathBuf,
    log: PathBuf,
}

fn rustc(source: &str, output: &Path, args: &[&str]) {
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let result = Command::new(compiler)
        .args(["--edition=2024", "-o"])
        .arg(output)
        .args(args)
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(source),
        )
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
}

impl Sdk {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("SDK with spaces");
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for name in ["lib", "include"] {
            std::fs::create_dir(root.join(name)).unwrap();
        }
        let config = bin.join(format!("llvm-config{}", std::env::consts::EXE_SUFFIX));
        rustc("sdk.rs", &config, &[]);
        std::fs::copy(
            &config,
            bin.join(format!("clang++{}", std::env::consts::EXE_SUFFIX)),
        )
        .unwrap();
        let helper = root.join(format!("fixture{}", std::env::consts::DLL_SUFFIX));
        let log = root.join("compiler-args");
        let sdk = Self {
            dir,
            config,
            helper,
            log,
        };
        sdk.library(None);
        sdk
    }

    fn library(&self, variant: Option<&str>) {
        let mut flags = vec!["--crate-type=cdylib"];
        if let Some(variant) = variant {
            flags.extend(["--cfg", variant]);
        }
        rustc("helper.rs", &self.helper, &flags);
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald-lto-build"));
        command
            .current_dir(self.dir.path())
            .arg("--llvm-config")
            .arg(&self.config)
            .env("BALD_MOCK_HELPER", &self.helper)
            .env("BALD_MOCK_ARGS", &self.log);
        command
    }
}

fn success(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn builds_versioned_and_explicit_outputs_with_quoted_sdk_paths() {
    let sdk = Sdk::new();
    let install = sdk.dir.path().join("install with spaces");
    let output = success(
        sdk.command()
            .arg("--install-dir")
            .arg(&install)
            .output()
            .unwrap(),
    );
    let library = install.join(format!(
        "{}bald-lto-23{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    ));
    assert!(library.is_file());
    assert!(output.contains("LLVM 23.1.0 shared helper"));
    assert_eq!(
        std::fs::read(&library).unwrap(),
        std::fs::read(&sdk.helper).unwrap()
    );
    let flags = std::fs::read_to_string(&sdk.log).unwrap();
    assert!(
        flags
            .lines()
            .any(|flag| Path::new(flag).ends_with("adapter/main.cpp"))
    );
    assert!(
        flags
            .lines()
            .any(|flag| Path::new(flag).ends_with("adapter/metadata.cpp"))
    );
    // An installed tool carries its sources: none are read from the checkout.
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    assert!(
        !flags
            .lines()
            .any(|flag| flag.ends_with(".cpp") && Path::new(flag).starts_with(&checkout)),
        "{flags}"
    );
    let include = format!(
        "-I{}",
        sdk.config
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("include")
            .display()
    );
    assert!(flags.lines().any(|flag| flag == include), "{flags}");
    assert!(flags.lines().any(|flag| flag == "-std=c++17"));

    // The verifier runs outside this process, so even Windows can replace it.
    std::fs::write(&library, b"previous helper").unwrap();
    success(
        sdk.command()
            .arg("--output")
            .arg(&library)
            .output()
            .unwrap(),
    );
    assert_eq!(
        std::fs::read(&library).unwrap(),
        std::fs::read(&sdk.helper).unwrap()
    );
    success(
        sdk.command()
            .arg("--output=relative-helper")
            .output()
            .unwrap(),
    );
    assert!(sdk.dir.path().join("relative-helper").is_file());
}

#[test]
fn failed_builds_and_verification_leave_the_installed_helper_untouched() {
    let sdk = Sdk::new();
    let installed = sdk.dir.path().join("installed-helper");
    std::fs::write(&installed, b"previous helper").unwrap();
    let modified = std::fs::metadata(&installed).unwrap().modified().unwrap();
    for (variant, expected) in [
        ("static-sdk", "use a shared LLVM SDK"),
        ("compiler-failure", "C++ compiler"),
        ("wrong_version", "does not match SDK"),
        ("missing_symbol", "helper has no bald_wasm_runtime_libcalls"),
        ("null_lookup", "missing LLVM intrinsic lookup address"),
        ("bad_lookup", "accepted an invalid name"),
        ("invalid-library", "cannot load LTO library"),
    ] {
        let mut command = sdk.command();
        command.arg("--output").arg(&installed);
        match variant {
            "static-sdk" => {
                command.env("BALD_MOCK_SHARED", "static");
            }
            "compiler-failure" => {
                command.env("BALD_MOCK_CXX_FAIL", "1");
            }
            "invalid-library" => {
                std::fs::write(&sdk.helper, b"invalid library").unwrap();
            }
            variant => sdk.library(Some(variant)),
        }
        let output = command.output().unwrap();
        assert!(!output.status.success(), "{variant}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{variant}: {output:?}"
        );
        assert_eq!(std::fs::read(&installed).unwrap(), b"previous helper");
        assert_eq!(
            std::fs::metadata(&installed).unwrap().modified().unwrap(),
            modified
        );
        assert!(!std::fs::read_dir(sdk.dir.path()).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".bald-lto-build-")
        }));
    }
}

#[test]
fn rejects_conflicting_options_and_reports_missing_tools() {
    let output = Command::new(env!("CARGO_BIN_EXE_bald-lto-build"))
        .args(["--output", "out", "--install-dir", "dir"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("mutually exclusive"));
    let output = Command::new(env!("CARGO_BIN_EXE_bald-lto-build"))
        .args(["--llvm-config", "/missing/bald-llvm-config"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot run"));
    success(
        Command::new(env!("CARGO_BIN_EXE_bald-lto-build"))
            .arg("--help")
            .output()
            .unwrap(),
    );
    let version = success(
        Command::new(env!("CARGO_BIN_EXE_bald-lto-build"))
            .arg("--version")
            .output()
            .unwrap(),
    );
    assert!(version.starts_with("bald-lto-build "), "{version}");
}

#[test]
fn cargo_reports_missing_sdk_with_installation_instructions() {
    let directory = TempDir::new().unwrap();
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "check",
            "--quiet",
            "--locked",
            "--offline",
            "-p",
            "bald-lto-built",
            "--manifest-path",
        ])
        .arg(manifest)
        .arg("--target-dir")
        .arg(directory.path())
        .env("LLVM_CONFIG", directory.path().join("missing-llvm-config"))
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    for text in [
        "cannot build Bald's LLVM LTO helper",
        "missing-llvm-config",
        "sudo apt-get install clang llvm-dev",
        "brew install llvm",
        "scripts/setup-windows.ps1",
        "LLVM_CONFIG",
    ] {
        assert!(error.contains(text), "missing {text}: {error}");
    }
}

/// `cargo check -p bald-lto-built` with only Rust, a C toolchain for build
/// scripts and `extra` on PATH (no host LLVM), in `target`.
#[cfg(unix)]
fn check_without_host_llvm(target: &Path, extra: Option<&Path>, cxx: Option<&Path>) -> Output {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let sysroot = Command::new(rustc).arg("--print=sysroot").output().unwrap();
    assert!(sysroot.status.success(), "{sysroot:?}");
    let bin = PathBuf::from(String::from_utf8(sysroot.stdout).unwrap().trim()).join("bin");
    let tools = target.join("tools");
    if !tools.exists() {
        std::fs::create_dir_all(&tools).unwrap();
        let path = std::env::var_os("PATH").unwrap_or_default();
        for name in ["cc", "ld", "as"] {
            if let Some(found) = std::env::split_paths(&path)
                .map(|dir| dir.join(name))
                .find(|path| path.is_file())
            {
                std::os::unix::fs::symlink(found, tools.join(name)).unwrap();
            }
        }
    }
    let path = std::env::join_paths(
        [tools, bin.clone()]
            .into_iter()
            .chain(extra.map(Into::into)),
    )
    .unwrap();
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .args([
            "check",
            "--locked",
            "--offline",
            "-p",
            "bald-lto-built",
            "--manifest-path",
        ])
        .arg(manifest)
        .arg("--target-dir")
        .arg(target.join("target"))
        .env("PATH", path)
        .env("RUSTC", bin.join("rustc"))
        .env_remove("LLVM_CONFIG")
        .env_remove("CXX")
        .env_remove("BALD_PE_LTO_SDK")
        .env("BALD_MOCK_SHARED", "static");
    if let Some(cxx) = cxx {
        command.env("CXX", cxx);
    }
    command.output().unwrap()
}

/// `cargo install` must work where LLVM is not installed, or only as a static
/// SDK (LLVM's release tarballs), as the helper only serves non-ELF LTO.
#[cfg(unix)]
#[test]
fn cargo_builds_without_a_usable_sdk_unless_one_is_named() {
    let directory = TempDir::new().unwrap();
    // PATH isolation cannot hide Homebrew's absolute fallback locations.
    // The empty candidate search is tested independently in sdk's unit tests.
    if [
        "/opt/homebrew/opt/llvm/bin/llvm-config",
        "/usr/local/opt/llvm/bin/llvm-config",
    ]
    .iter()
    .any(|path| Path::new(path).is_file())
    {
        eprintln!("skipping: no-SDK Cargo fixture; absolute Homebrew SDK is installed");
    } else {
        let output = check_without_host_llvm(directory.path(), None, None);
        assert!(output.status.success(), "{output:?}");
        let warnings = String::from_utf8_lossy(&output.stderr);
        for text in [
            "no LLVM development SDK found",
            "without an embedded LTO helper",
            "bald-lto-build",
        ] {
            assert!(warnings.contains(text), "missing {text}: {warnings}");
        }
    }

    // An SDK on PATH whose helper cannot be built: a static LLVM.
    let sdk = Sdk::new();
    let bin = sdk.config.parent().unwrap();
    std::fs::write(
        bin.parent().unwrap().join("lib").join(format!(
            "{}LTO{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        )),
        b"",
    )
    .unwrap();
    let output = check_without_host_llvm(directory.path(), Some(bin), None);
    assert!(output.status.success(), "{output:?}");
    let warnings = String::from_utf8_lossy(&output.stderr);
    for text in [
        "cannot build the LTO helper",
        "use a shared LLVM SDK",
        "without an embedded LTO helper",
    ] {
        assert!(warnings.contains(text), "missing {text}: {warnings}");
    }

    // Naming the compiler makes the same failure an error.
    let output = check_without_host_llvm(
        directory.path(),
        Some(bin),
        Some(&bin.join(format!("clang++{}", std::env::consts::EXE_SUFFIX))),
    );
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("use a shared LLVM SDK"), "{error}");
    assert!(
        error.contains("cannot build Bald's LLVM LTO helper"),
        "{error}"
    );
}
