use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::{fs, io};

use anyhow::{Context, Result, bail, ensure};
use semver::Version;
use serde_json::{Map, Value, json};

use crate::distribution::{DISTRIBUTION, Frontend, PLATFORM_DATA, Platform};
use crate::files::{copy_tree, make_executable, write_json};

#[derive(Default)]
struct Options {
    version: String,
    scope: Option<String>,
    artifacts: Option<PathBuf>,
    output: Option<PathBuf>,
    platforms: Vec<String>,
    frontends: Vec<String>,
}

fn parse(args: &[OsString]) -> Result<Options> {
    let mut options = Options::default();
    let mut values = args.iter();
    while let Some(flag) = values.next() {
        let (flag, value) = if let Some((flag, value)) = flag.to_str().and_then(|flag| flag.split_once('=')) {
            (Some(flag), OsStr::new(value))
        } else {
            let value = values.next().with_context(|| format!("Missing value for {}", flag.to_string_lossy()))?;
            (flag.to_str(), value.as_os_str())
        };
        let text = || value.to_str().context("Expected a UTF-8 option value");
        match flag {
            Some("--version") => options.version = text()?.into(),
            Some("--scope") => options.scope = Some(text()?.into()),
            Some("--artifacts") => options.artifacts = Some(value.into()),
            Some("--output") => options.output = Some(value.into()),
            Some("--platform") => options.platforms.push(text()?.into()),
            Some("--package") => options.frontends.push(text()?.into()),
            _ => bail!("Unknown prepare option: {}", flag.unwrap_or("(invalid UTF-8)")),
        }
    }
    Ok(options)
}

fn validate_binary_tree(source: &Path, platform: &Platform, frontend: &Frontend) -> Result<()> {
    let bin = source.join("bin");
    for binary in DISTRIBUTION.frontends.iter().flat_map(Frontend::all_binaries) {
        let file = bin.join(platform.executable(binary));
        if frontend.binaries(platform).any(|shipped| shipped == binary) {
            let metadata = fs::metadata(&file).with_context(|| format!("Missing binary: {}", file.display()))?;
            ensure!(metadata.is_file() && metadata.len() != 0, "Missing or empty binary: {}", file.display());
        } else {
            ensure!(!file.try_exists()?, "Unexpected linker {binary} in {}", bin.display());
        }
    }
    Ok(())
}

fn write_package(directory: &Path, version: &str, mut manifest: Value) -> Result<()> {
    manifest["version"] = json!(version);
    manifest["license"] = json!("MIT");
    manifest["repository"] = json!({ "type": "git", "url": "https://github.com/kevinheavey/bald.git" });
    manifest["publishConfig"] = json!({ "access": "public" });
    manifest["engines"] = json!({ "node": ">=22" });
    fs::create_dir(directory)?;
    write_json(&directory.join("package.json"), &manifest)?;
    fs::write(directory.join("LICENSE"), include_bytes!("../../../LICENSE"))?;
    Ok(())
}

fn stage(
    artifacts: &Path,
    output: &Path,
    version: &str,
    scope: &str,
    platforms: &[&Platform],
    frontends: &[&Frontend],
) -> Result<()> {
    for frontend in frontends {
        let name = &frontend.name;
        let installer = format!("{scope}/{name}");
        let mut dependencies = Map::new();
        for platform in platforms {
            let key = &platform.key;
            let package = format!("{installer}-{key}");
            let directory = output.join(format!("{name}-{key}"));
            let mut manifest = json!({
                "name": package, "description": format!("Prebuilt {name} for {key}"),
                "os": [&platform.os], "cpu": [&platform.cpu],
                "bin": { name: format!("bin/{}", platform.executable(name)) },
                "files": ["bin/", "lib/", "licenses/", "NOTICE"],
            });
            if let Some(libc) = &platform.libc {
                manifest["libc"] = json!([libc]);
            }
            write_package(&directory, version, manifest)?;
            let source = artifacts.join(key).join(name);
            copy_tree(&source.join("bin"), &directory.join("bin"))?;
            for binary in frontend.binaries(platform) {
                make_executable(&directory.join("bin").join(platform.executable(binary)))?;
            }
            for entry in ["lib", "licenses", "NOTICE"] {
                if source.join(entry).try_exists()? {
                    copy_tree(&source.join(entry), &directory.join(entry))?;
                }
            }
            fs::write(
                directory.join("README.md"),
                format!(
                    "# {package}\n\nThis package installs the native {name} command for {key} without lifecycle scripts. See the [installation guide](https://github.com/kevinheavey/bald#installing) for LTO runtime requirements.\n"
                ),
            )?;
            dependencies.insert(package, json!(version));
        }
        let directory = output.join(name);
        write_package(
            &directory,
            version,
            json!({
                "name": installer, "description": format!("Prebuilt {name} linker with LTO support"),
                "bin": { name: format!("native/bin/{name}.exe") },
                "scripts": { "preinstall": "node install.cjs" },
                "files": ["install.cjs", "platforms.json"], "optionalDependencies": dependencies,
            }),
        )?;
        fs::write(directory.join("install.cjs"), include_bytes!("../../../npm/install.cjs"))?;
        fs::write(directory.join("platforms.json"), PLATFORM_DATA)?;
        fs::write(directory.join("README.md"), include_str!("../../../npm/INSTALL.md").replace("@bald-linker", scope))?;
    }
    Ok(())
}

pub fn prepare(args: &[OsString]) -> Result<()> {
    let options = parse(args)?;
    let version = Version::parse(&options.version).context("Supply an exact SemVer version")?;
    ensure!(version.build.is_empty(), "Supply an exact SemVer version without build metadata");
    let scope = options.scope.as_deref().unwrap_or("@bald-linker");
    ensure!(
        scope.strip_prefix('@').is_some_and(|name| {
            name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && name.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }) && DISTRIBUTION.frontends.iter().all(|frontend| DISTRIBUTION.platforms.iter().all(|platform| scope.len()
            + frontend.name.len()
            + platform.key.len()
            + 2
            <= 214)),
        "Scope must look like @bald-linker and fit npm package name limits"
    );
    ensure!(
        !options.platforms.is_empty()
            && options.platforms.iter().collect::<HashSet<_>>().len() == options.platforms.len(),
        "Select at least one unique --platform"
    );
    ensure!(
        options.frontends.iter().collect::<HashSet<_>>().len() == options.frontends.len(),
        "Select at least one unique --package"
    );
    let platforms = options
        .platforms
        .iter()
        .map(|key| {
            DISTRIBUTION
                .platforms
                .iter()
                .find(|platform| platform.key == *key)
                .with_context(|| format!("Unknown platform: {key}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let frontends = if options.frontends.is_empty() {
        DISTRIBUTION.frontends.iter().collect()
    } else {
        options
            .frontends
            .iter()
            .map(|name| {
                DISTRIBUTION
                    .frontends
                    .iter()
                    .find(|frontend| frontend.name == *name)
                    .with_context(|| format!("Unknown package: {name}"))
            })
            .collect::<Result<Vec<_>>>()?
    };
    let artifacts = options.artifacts.context("--artifacts is required")?;
    let output = std::path::absolute(options.output.context("--output is required")?)?;
    for platform in &platforms {
        for frontend in &frontends {
            validate_binary_tree(&artifacts.join(&platform.key).join(&frontend.name), platform, frontend)?;
        }
    }
    fs::create_dir_all(output.parent().context("Expected an output directory")?)?;
    if let Err(error) = fs::create_dir(&output) {
        ensure!(error.kind() != io::ErrorKind::AlreadyExists, "Output already exists: {}", output.display());
        return Err(error).with_context(|| format!("Creating {}", output.display()));
    }
    let result = stage(&artifacts, &output, &options.version, scope, &platforms, &frontends);
    if result.is_err() {
        let _ = fs::remove_dir_all(&output);
    }
    result
}
