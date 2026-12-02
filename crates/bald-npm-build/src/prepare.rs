use std::collections::{BTreeMap, HashSet};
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
    version: Option<String>,
    versions: Option<BTreeMap<String, String>>,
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
            Some("--version") => options.version = Some(text()?.into()),
            Some("--versions") => {
                options.versions = Some(serde_json::from_str(text()?).context("Reading package versions")?)
            }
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
    manifest["description"] = json!("The world's fastest linker");
    manifest["license"] = json!("MIT");
    manifest["repository"] = json!({ "type": "git", "url": "https://github.com/kevinheavey/bald.git" });
    manifest["publishConfig"] = json!({ "access": "public" });
    manifest["engines"] = json!({ "node": ">=22" });
    fs::create_dir(directory)?;
    write_json(&directory.join("package.json"), &manifest)?;
    fs::write(directory.join("LICENSE"), include_bytes!("../../../LICENSE"))?;
    Ok(())
}

fn write_readme(
    directory: &Path,
    package: &str,
    scope: &str,
    version: &str,
    platform: Option<&Platform>,
) -> Result<()> {
    let spec = if version.contains('-') { format!("{package}@{version}") } else { package.to_owned() };
    let (intro, install) = match platform {
        Some(platform) => (
            format!("`{package}` contains the native binary for `{}`.", platform.key),
            format!("npm install -g --ignore-scripts {spec}"),
        ),
        None => (
            format!("[Install `{package}` with npm](#npm)."),
            format!("npm install -g --allow-scripts={package} {spec}"),
        ),
    };
    let mut readme = include_str!("../../../README.md")
        .replace("# Bald\n", &format!("# Bald\n\n{intro}\n"))
        .replace("npm install -g --allow-scripts=@bald-linker/bald @bald-linker/bald", &install)
        .replace("| `@bald-linker/", &format!("| `{scope}/"))
        .replace("src=\"assets/", "src=\"https://raw.githubusercontent.com/kevinheavey/bald/main/assets/");
    for path in ["clanker-docs/", "crates/", "npm/", "scripts/"] {
        readme =
            readme.replace(&format!("]({path}"), &format!("](https://github.com/kevinheavey/bald/blob/main/{path}"));
    }
    fs::write(directory.join("README.md"), readme)?;
    Ok(())
}

fn stage(
    artifacts: &Path,
    output: &Path,
    scope: &str,
    platforms: &[&Platform],
    frontends: &[(&Frontend, &str)],
) -> Result<()> {
    for (frontend, version) in frontends.iter().copied() {
        let name = &frontend.name;
        let installer = format!("{scope}/{name}");
        let mut dependencies = Map::new();
        for platform in platforms {
            let key = &platform.key;
            let package = format!("{installer}-{key}");
            let directory = output.join(format!("{name}-{key}"));
            let mut manifest = json!({
                "name": package,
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
            write_readme(&directory, &package, scope, version, Some(platform))?;
            dependencies.insert(package, json!(version));
        }
        let directory = output.join(name);
        write_package(
            &directory,
            version,
            json!({
                "name": installer,
                "bin": { name: format!("native/bin/{name}.exe") },
                "scripts": { "preinstall": "node install.cjs" },
                "files": ["install.cjs", "platforms.json"], "optionalDependencies": dependencies,
            }),
        )?;
        fs::write(directory.join("install.cjs"), include_bytes!("../../../npm/install.cjs"))?;
        fs::write(directory.join("platforms.json"), PLATFORM_DATA)?;
        write_readme(&directory, &installer, scope, version, None)?;
    }
    Ok(())
}

pub fn prepare(args: &[OsString]) -> Result<()> {
    let options = parse(args)?;
    let frontends = package_versions(&options)?;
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
    let artifacts = options.artifacts.as_deref().context("--artifacts is required")?;
    let output = std::path::absolute(options.output.as_deref().context("--output is required")?)?;
    for platform in &platforms {
        for (frontend, _) in &frontends {
            validate_binary_tree(&artifacts.join(&platform.key).join(&frontend.name), platform, frontend)?;
        }
    }
    fs::create_dir_all(output.parent().context("Expected an output directory")?)?;
    if let Err(error) = fs::create_dir(&output) {
        ensure!(error.kind() != io::ErrorKind::AlreadyExists, "Output already exists: {}", output.display());
        return Err(error).with_context(|| format!("Creating {}", output.display()));
    }
    let result = stage(artifacts, &output, scope, &platforms, &frontends);
    if result.is_err() {
        let _ = fs::remove_dir_all(&output);
    }
    result
}

fn package_versions(options: &Options) -> Result<Vec<(&Frontend, &str)>> {
    let find = |name: &str| {
        DISTRIBUTION
            .frontends
            .iter()
            .find(|frontend| frontend.name == name)
            .with_context(|| format!("Unknown package: {name}"))
    };
    let frontends = match (&options.version, &options.versions) {
        (None, Some(versions)) => {
            ensure!(!versions.is_empty(), "Select at least one package in --versions");
            ensure!(options.frontends.is_empty(), "--versions selects packages and cannot be combined with --package");
            versions.iter().map(|(name, version)| Ok((find(name)?, version.as_str()))).collect::<Result<Vec<_>>>()?
        }
        (Some(version), None) => {
            ensure!(
                options.frontends.iter().collect::<HashSet<_>>().len() == options.frontends.len(),
                "Select at least one unique --package"
            );
            if options.frontends.is_empty() {
                DISTRIBUTION.frontends.iter().map(|frontend| (frontend, version.as_str())).collect()
            } else {
                options.frontends.iter().map(|name| Ok((find(name)?, version.as_str()))).collect::<Result<Vec<_>>>()?
            }
        }
        _ => bail!("Supply either --version or --versions"),
    };
    for (frontend, version) in &frontends {
        let version =
            Version::parse(version).with_context(|| format!("Supply an exact SemVer version for {}", frontend.name))?;
        ensure!(version.build.is_empty(), "Supply an exact SemVer version without build metadata");
    }
    Ok(frontends)
}
