//! The reference LLD that tests compare bald against.
//!
//! Every reference comparison uses one LLD: the pinned Rust toolchain's
//! `rust-lld` (or `BALD_REFERENCE_LLD` when set: a `rust-lld` path, relative
//! to the workspace root), so the expected behaviour is the same on every
//! machine and needs no host install.
//! A toolchain bump moves the reference. `rust-lld` picks its flavor from
//! argv[0], so the flavors are links (copies on Windows) named after it, in one
//! directory under the target directory.

use std::{
    hash::{DefaultHasher, Hash, Hasher},
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

/// The oldest LLD major version the tests' expectations hold for.
const MINIMUM_MAJOR: u32 = 23;

/// An LLD driver, selected by the executable's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    LdLld,
    LldLink,
    WasmLd,
    Ld64Lld,
}

const FLAVORS: [Flavor; 4] = [Flavor::LdLld, Flavor::LldLink, Flavor::WasmLd, Flavor::Ld64Lld];

impl Flavor {
    /// The driver's executable name, without a host suffix.
    pub fn name(self) -> &'static str {
        match self {
            Flavor::LdLld => "ld.lld",
            Flavor::LldLink => "lld-link",
            Flavor::WasmLd => "wasm-ld",
            Flavor::Ld64Lld => "ld64.lld",
        }
    }

    fn file_name(self) -> String {
        format!("{}{}", self.name(), std::env::consts::EXE_SUFFIX)
    }
}

/// A command running the reference LLD as `flavor`.
pub fn reference_lld(flavor: Flavor) -> Command {
    Command::new(reference_lld_path(flavor))
}

pub fn reference_lld_path(flavor: Flavor) -> PathBuf {
    reference_lld_dir().join(flavor.file_name())
}

/// A directory holding every reference LLD flavor under its usual name, for
/// compiler drivers (`-fuse-ld=lld`, `-B`) and scripts that search `PATH`.
pub fn reference_lld_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let rust_lld = rust_lld();
        let dir = flavor_dir(&rust_lld);
        check_version(&dir.join(Flavor::LdLld.file_name()), &rust_lld);
        dir
    })
}

/// gcc or clang flags that make the driver link with the reference LLD: the
/// flavor directory as a program prefix, then `-fuse-ld=lld`.
pub fn fuse_ld_lld() -> [String; 2] {
    [format!("-B{}{}", reference_lld_dir().display(), std::path::MAIN_SEPARATOR), "-fuse-ld=lld".to_string()]
}

/// `BALD_REFERENCE_LLD`, else the pinned toolchain's `rust-lld`.
fn rust_lld() -> PathBuf {
    if let Some(path) = std::env::var_os("BALD_REFERENCE_LLD") {
        let path = reference_lld_override(&path);
        assert!(path.is_file(), "BALD_REFERENCE_LLD={} is not a file", path.display());
        return path;
    }
    let sysroot = rustc(&["--print", "sysroot"]);
    let verbose = rustc(&["-vV"]);
    let host = verbose
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .unwrap_or_else(|| panic!("`rustc -vV` names no host:\n{verbose}"));
    let path = Path::new(sysroot.trim())
        .join("lib/rustlib")
        .join(host.trim())
        .join("bin")
        .join(format!("rust-lld{}", std::env::consts::EXE_SUFFIX));
    assert!(
        path.is_file(),
        "the reference LLD {} is missing; the pinned Rust toolchain ships it \
         (or set BALD_REFERENCE_LLD to a rust-lld of LLD {MINIMUM_MAJOR} or newer)",
        path.display()
    );
    path
}

/// `BALD_REFERENCE_LLD` as a path: a relative one names a file under the
/// workspace root, as in scripts/reference_lld.py, not under whichever
/// directory cargo runs the test from.
fn reference_lld_override(value: &std::ffi::OsStr) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let path = root.join(value);
    std::path::absolute(&path).unwrap_or(path)
}

fn rustc(args: &[&str]) -> String {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(&rustc)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run {} {args:?}: {error}", rustc.display()));
    assert!(output.status.success(), "{} {args:?}: {}", rustc.display(), String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).expect("rustc prints UTF-8")
}

/// A directory of flavor links to `rust_lld`, keyed by the file's identity
/// and published by an atomic rename so parallel test processes share it.
fn flavor_dir(rust_lld: &Path) -> PathBuf {
    let mut hasher = DefaultHasher::new();
    rust_lld.hash(&mut hasher);
    if let Ok(metadata) = std::fs::metadata(rust_lld) {
        metadata.len().hash(&mut hasher);
        metadata.modified().ok().hash(&mut hasher);
    }
    let root = parent_dir();
    let dir = root.join(format!("{:016x}", hasher.finish()));
    if dir.is_dir() {
        return dir;
    }
    std::fs::create_dir_all(&root).unwrap_or_else(|error| panic!("create {}: {error}", root.display()));
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.subsec_nanos());
    let staging = root.join(format!(".staging-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&staging).unwrap_or_else(|error| panic!("create {}: {error}", staging.display()));
    for flavor in FLAVORS {
        let link = staging.join(flavor.file_name());
        link_file(rust_lld, &link)
            .unwrap_or_else(|error| panic!("link {} to {}: {error}", link.display(), rust_lld.display()));
    }
    if std::fs::rename(&staging, &dir).is_err() {
        // Another process published the directory first.
        let _ = std::fs::remove_dir_all(&staging);
        assert!(dir.is_dir(), "publish the reference LLD directory {}", dir.display());
    }
    dir
}

/// `target/<profile>/reference-lld` beside the test executable, else a
/// directory under the system temporary directory.
fn parent_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| {
            let deps = exe.parent()?;
            (deps.file_name()? == "deps").then(|| deps.parent().map(Path::to_path_buf))?
        })
        .map_or_else(|| std::env::temp_dir().join("bald-reference-lld"), |profile| profile.join("reference-lld"))
}

fn link_file(original: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(original, link)
    }
    #[cfg(not(unix))]
    {
        std::fs::copy(original, link).map(drop)
    }
}

/// Stage a GCC-compatible `ld` launcher for Bald's GNU ELF driver.
pub fn stage_gcc_linker(binary: &Path, linker: &Path) -> std::io::Result<()> {
    if linker.file_name().is_none_or(|name| name != "ld") {
        return link_file(binary, linker);
    }
    #[cfg(unix)]
    {
        let alias = linker.with_file_name("ld.bfd");
        if !alias.exists() {
            link_file(binary, &alias)?;
        }
        let launcher = Path::new(env!("CARGO_MANIFEST_DIR")).join("ld-launcher.sh");
        link_file(&launcher, linker)
    }
    #[cfg(not(unix))]
    {
        link_file(binary, linker)
    }
}

/// Keep the selected GNU driver when a GCC fixture gives it the `ld` name.
pub fn stage_elf_linker(binary: impl AsRef<Path>, linker: impl AsRef<Path>) -> std::io::Result<()> {
    let (binary, linker) = (binary.as_ref(), linker.as_ref());
    let name = linker.file_name().and_then(|name| name.to_str());
    if binary.file_name().is_some_and(|name| name == "ld.bfd") {
        if name == Some("ld") {
            return stage_gcc_linker(binary, linker);
        }
        #[cfg(unix)]
        if name == Some("ld.bfd") && std::fs::read_link(linker).is_ok_and(|target| target == binary) {
            return Ok(());
        }
    }
    link_file(binary, linker)
}

/// Add the explicit driver before any options added by a fixture helper.
pub fn take_elf_flavor<'a>(command: &mut std::process::Command, args: &'a [&'a str]) -> Vec<&'a str> {
    let Some(index) = args.windows(2).position(|pair| matches!(pair, ["-flavor", "ld.bfd" | "ld.lld"])) else {
        return args.to_vec();
    };
    command.args(&args[index..index + 2]);
    [&args[..index], &args[index + 2..]].concat()
}

fn check_version(ld_lld: &Path, rust_lld: &Path) {
    let output = Command::new(ld_lld)
        .arg("--version")
        .output()
        .unwrap_or_else(|error| panic!("run the reference LLD {}: {error}", rust_lld.display()));
    let text = String::from_utf8_lossy(&output.stdout);
    let major = text
        .split_whitespace()
        .skip_while(|word| *word != "LLD")
        .nth(1)
        .and_then(|version| version.split('.').next()?.parse::<u32>().ok());
    assert!(
        output.status.success() && major.is_some_and(|major| major >= MINIMUM_MAJOR),
        "the reference LLD {} reports {:?}; tests expect LLD {MINIMUM_MAJOR} or newer \
         (the pinned toolchain's rust-lld, or BALD_REFERENCE_LLD)",
        rust_lld.display(),
        text.trim()
    );
}

#[cfg(test)]
mod tests {
    use super::{Flavor, reference_lld, reference_lld_override};
    use std::path::Path;

    #[test]
    fn every_flavor_runs_the_reference_lld() {
        for flavor in [Flavor::LdLld, Flavor::LldLink, Flavor::WasmLd, Flavor::Ld64Lld] {
            let output = reference_lld(flavor).arg("--version").output().unwrap();
            assert!(output.status.success(), "{}", flavor.name());
            assert!(String::from_utf8_lossy(&output.stdout).starts_with("LLD "));
        }
    }

    #[test]
    fn a_relative_override_names_a_file_under_the_workspace_root() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let resolved = reference_lld_override("rust-toolchain.toml".as_ref());
        assert!(resolved.is_absolute());
        assert_eq!(resolved.canonicalize().unwrap(), workspace.join("rust-toolchain.toml").canonicalize().unwrap());
        let absolute = workspace.canonicalize().unwrap().join("Cargo.toml");
        assert_eq!(reference_lld_override(absolute.as_os_str()), absolute);
    }
}
