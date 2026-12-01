use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};

use crate::distribution::{DISTRIBUTION, Platform};
use crate::files::{copy_tree, make_executable};
use crate::licenses;

fn run(command: &mut Command) -> Result<()> {
    let status = command.status().with_context(|| format!("Running {command:?}"))?;
    ensure!(status.success(), "{command:?} failed with {status}");
    Ok(())
}

fn checked_output(command: &mut Command) -> Result<Vec<u8>> {
    let output = command.output().with_context(|| format!("Running {command:?}"))?;
    ensure!(output.status.success(), "{command:?} failed: {}", String::from_utf8_lossy(&output.stderr));
    Ok(output.stdout)
}

fn platform(key: &str) -> Result<&'static Platform> {
    DISTRIBUTION
        .platforms
        .iter()
        .find(|platform| platform.key == key)
        .with_context(|| format!("Unknown platform: {key}"))
}

pub fn build(key: &str, frontends: &[&str]) -> Result<()> {
    let platform = platform(key)?;
    let rustc = checked_output(Command::new("rustc").arg("-vV"))?;
    let host = std::str::from_utf8(&rustc)?
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .context("rustc did not report a host target")?;
    ensure!(host == platform.target, "Expected native host {}, found {host}", platform.target);

    let cargo = |subcommand| {
        let mut command = Command::new("cargo");
        command.arg(subcommand).arg("--locked");
        // Dynamic musl is needed to load LLVM and GNU plugins with LTO enabled.
        match platform.libc.as_deref() {
            Some("musl") => {
                command.env("RUSTFLAGS", "-Ctarget-feature=-crt-static");
            }
            Some("glibc") => {
                command.env("RUSTFLAGS", "-Clink-arg=-Wl,-z,pack-relative-relocs");
            }
            _ => {}
        }
        command
    };
    run(cargo("build")
        .args(["--release", "--config", "profile.release.strip=\"debuginfo\""])
        .args(frontends.iter().flat_map(|&frontend| ["-p", frontend])))?;
    let metadata = checked_output(cargo("metadata").args(["--format-version", "1", "--filter-platform", host]))?;
    let metadata: licenses::Metadata = serde_json::from_slice(&metadata).context("Reading Cargo metadata")?;
    let output = std::path::absolute(Path::new("target"))?;
    let notices = output.join("npm-dependency-licenses");
    licenses::collect(&metadata, &notices)?;
    let artifacts = output.join("npm-artifacts").join(key);
    for frontend in DISTRIBUTION.frontends.iter().filter(|frontend| frontends.contains(&frontend.name.as_str())) {
        let directory = artifacts.join(&frontend.name);
        let bin = directory.join("bin");
        fs::create_dir_all(&bin)?;
        copy_tree(&notices, &directory.join("licenses"))?;
        for binary in frontend.binaries(platform) {
            let file = platform.executable(binary);
            let destination = bin.join(&file);
            fs::copy(metadata.target_directory.join("release").join(file), &destination)?;
            make_executable(&destination)?;
            run(Command::new(&destination).arg("--version"))?;
            checked_output(Command::new(&destination).arg("--help"))?;
        }
    }
    smoke(platform, &artifacts, frontends)
}

fn smoke(platform: &Platform, artifacts: &Path, frontends: &[&str]) -> Result<()> {
    let temporary = tempfile::Builder::new().prefix("npm-lto-smoke-").tempdir_in("target")?;
    let root = std::path::absolute(temporary.path())?;
    let cache = root.join("cache");
    let source = root.join("f.c");
    fs::write(&source, "int f(void) { return 42; }\n")?;
    let clang = std::env::var_os("CLANG").filter(|path| !path.is_empty()).unwrap_or_else(|| "clang".into());
    let smoke_command = |program: &Path| {
        let mut command = Command::new(program);
        command.env("XDG_CACHE_HOME", &cache).env("LOCALAPPDATA", &cache);
        command
    };
    let pe_target = if platform.os == "win32" { platform.target.as_str() } else { "x86_64-pc-windows-msvc" };
    let cases: [(&str, &str, &[u8], &[&str]); 3] = [
        ("bald-wasm", "wasm32-unknown-unknown", b"\0asm", &["--no-entry", "--export=f"]),
        (
            "bald-macho",
            "arm64-apple-macos11",
            &[0xcf, 0xfa, 0xed, 0xfe],
            &["-dylib", "-arch", "arm64", "-platform_version", "macos", "11.0", "11.0"],
        ),
        ("bald-pe", pe_target, b"MZ", &["/entry:f", "/subsystem:console"]),
    ];
    for (frontend, target, magic, flags) in cases {
        let object = root.join(format!("{frontend}.o"));
        run(Command::new(&clang).args(["-target", target, "-flto", "-c"]).arg(&source).arg("-o").arg(&object))?;
        for linker in [frontend, "bald"].into_iter().filter(|linker| frontends.contains(linker)) {
            let binary = artifacts.join(linker).join("bin").join(platform.executable(linker));
            let output = root.join(format!("{frontend}-{linker}.out"));
            let mut command = smoke_command(&binary);
            if frontend == "bald-wasm" && linker == "bald" {
                command.arg("-mwasm32");
            }
            command.args(flags).arg(&object);
            if frontend == "bald-pe" {
                let mut flag = OsString::from("/out:");
                flag.push(&output);
                command.arg(flag);
            } else {
                command.arg("-o").arg(&output);
            }
            run(&mut command)?;
            let mut header = [0; 4];
            File::open(&output)?.read_exact(&mut header[..magic.len()])?;
            ensure!(&header[..magic.len()] == magic, "Invalid {frontend} LTO output from {linker}");
        }
    }
    let helpers = cache.join("bald/lto");
    ensure!(
        helpers.is_dir() && !helpers.join("built").exists() && fs::read_dir(&helpers)?.next().is_some(),
        "LTO smoke tests must use the embedded helper without compiling one on demand"
    );
    if platform.os == "linux" {
        smoke_gcc(artifacts, &root, &cache, frontends)?;
    }
    Ok(())
}

#[cfg(unix)]
fn smoke_gcc(artifacts: &Path, root: &Path, cache: &Path, frontends: &[&str]) -> Result<()> {
    use std::os::unix::fs::symlink;
    let main = root.join("main.c");
    fs::write(&main, "int main(void) { return 0; }\n")?;
    for linker in ["bald", "bald-elf"].into_iter().filter(|linker| frontends.contains(linker)) {
        let aliases = root.join(linker);
        fs::create_dir(&aliases)?;
        symlink(artifacts.join(linker).join("bin").join(linker), aliases.join("ld"))?;
        let mut prefix = aliases.into_os_string();
        prefix.push("/");
        let output = root.join(format!("{linker}-gcc-lto"));
        run(Command::new("gcc")
            .args(["-flto", "-B"])
            .arg(prefix)
            .arg(&main)
            .arg("-o")
            .arg(&output)
            .env("XDG_CACHE_HOME", cache)
            .env("LOCALAPPDATA", cache))?;
        run(&mut Command::new(output))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn smoke_gcc(_: &Path, _: &Path, _: &Path, _: &[&str]) -> Result<()> {
    anyhow::bail!("GNU LTO smoke tests require a native Linux host")
}
