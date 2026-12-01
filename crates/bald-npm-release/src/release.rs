use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use bald_npm_build::distribution::platform_names;

use crate::{npm, plan};

const INVENTORY: &str = "npm-release.json";

#[derive(Deserialize)]
struct Manifest {
    name: String,
    version: String,
}

#[derive(Deserialize, Serialize)]
struct Package {
    name: String,
    version: String,
    file: String,
    integrity: String,
}

fn package_directories(frontends: &[&str]) -> impl Iterator<Item = String> {
    frontends
        .iter()
        .flat_map(|frontend| platform_names().map(move |platform| format!("{frontend}-{platform}")))
        .chain(frontends.iter().copied().map(str::to_owned))
}

fn tarball_path(directory: &Path, file: &str) -> Result<PathBuf> {
    let mut components = Path::new(file).components();
    ensure!(
        file.ends_with(".tgz")
            && !file.contains(['/', '\\', ':'])
            && matches!(components.next(), Some(Component::Normal(_)))
            && components.next().is_none(),
        "Invalid tarball filename: {file}"
    );
    Ok(directory.join(file))
}

fn integrity(file: &Path) -> Result<String> {
    let mut source = File::open(file).with_context(|| format!("Opening {}", file.display()))?;
    let mut sha512 = Sha512::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        sha512.update(&buffer[..count]);
    }
    Ok(format!("sha512-{}", STANDARD.encode(sha512.finalize())))
}

pub(crate) fn pack(input: &Path, output: &Path, frontends: &[&str]) -> Result<()> {
    fs::create_dir_all(output)?;
    let output = std::path::absolute(output)?;
    let mut packages = Vec::new();
    // Publish order: all the native packages, then the installer packages.
    for package in package_directories(frontends) {
        let input = input.join(package);
        let manifest_path = input.join("package.json");
        let manifest: Manifest = serde_json::from_reader(File::open(&manifest_path)?)
            .with_context(|| format!("Reading {}", manifest_path.display()))?;
        let file = npm::pack(&input, &output)?;
        let integrity = integrity(&tarball_path(&output, &file)?)?;
        packages.push(Package { name: manifest.name, version: manifest.version, file, integrity });
    }
    let mut inventory = serde_json::to_vec_pretty(&packages)?;
    inventory.push(b'\n');
    fs::write(output.join(INVENTORY), inventory)?;
    Ok(())
}

fn validate_packages(
    packages: &[Package],
    directory: &Path,
    scope: &str,
    version: &str,
    frontends: &[&str],
) -> Result<()> {
    let expected = package_directories(frontends).map(|package| format!("{scope}/{package}"));
    ensure!(
        packages.iter().map(|package| package.name.as_str()).eq(expected),
        "Release inventory must contain the selected packages' platform payloads followed by their installers"
    );
    for package in packages {
        ensure!(package.version == version, "Invalid release entry: {}", package.name);
        let path = tarball_path(directory, &package.file)?;
        ensure!(integrity(&path)? == package.integrity, "Tarball integrity mismatch: {}", package.file);
    }
    Ok(())
}

fn publish_packages(
    directory: &Path,
    scope: &str,
    version: &str,
    tag: &str,
    frontends: &[&str],
    mut registry_integrity: impl FnMut(&str) -> Result<Option<String>>,
    mut publish: impl FnMut(&Path, &str) -> Result<()>,
) -> Result<()> {
    let parsed_version = Version::parse(version).context("Supply an exact SemVer version")?;
    ensure!(parsed_version.build.is_empty(), "Supply a version without build metadata");
    ensure!(tag == plan::npm_tag(&parsed_version), "Stable releases use latest; prereleases use next");
    let directory = std::path::absolute(directory)?;
    let packages: Vec<Package> = serde_json::from_reader(File::open(directory.join(INVENTORY))?)?;
    validate_packages(&packages, &directory, scope, version, frontends)?;
    for package in packages {
        let spec = format!("{}@{version}", package.name);
        if let Some(existing) = registry_integrity(&spec)? {
            ensure!(existing == package.integrity, "{spec} already exists with different contents");
            println!("Already published: {spec}");
        } else {
            publish(&directory.join(package.file), tag)?;
        }
    }
    Ok(())
}

pub(crate) fn publish(directory: &Path, scope: &str, version: &str, tag: &str, frontends: &[&str]) -> Result<()> {
    publish_packages(directory, scope, version, tag, frontends, npm::registry_integrity, npm::publish)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use anyhow::{Result, bail};

    use super::{INVENTORY, Package, integrity, package_directories, publish_packages, validate_packages};
    use bald_npm_build::distribution::release_frontends;

    const SCOPE: &str = "@bald-linker";
    const VERSION: &str = "0.0.0-rc.1";

    fn inventory(directory: &Path, frontends: &[&str]) -> Result<Vec<Package>> {
        let mut packages = Vec::new();
        for package in package_directories(frontends) {
            let name = format!("{SCOPE}/{package}");
            let file = format!("{package}.tgz");
            let path = directory.join(&file);
            fs::write(&path, name.as_bytes())?;
            packages.push(Package { name, version: VERSION.into(), file, integrity: integrity(&path)? });
        }
        fs::write(directory.join(INVENTORY), serde_json::to_vec(&packages)?)?;
        Ok(packages)
    }

    #[test]
    fn skips_identical_packages_and_publishes_payloads_before_installers() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let frontends = release_frontends("bald,bald-elf")?;
        let packages = inventory(directory.path(), &frontends)?;
        let mut published = Vec::new();
        let mut checked = Vec::new();
        publish_packages(
            directory.path(),
            SCOPE,
            VERSION,
            "next",
            &frontends,
            |spec| {
                checked.push(spec.to_owned());
                Ok((spec == format!("{}@{VERSION}", packages[0].name)).then(|| packages[0].integrity.clone()))
            },
            |tarball, tag| {
                assert_eq!(tag, "next");
                published.push(tarball.file_name().expect("tarball filename").to_string_lossy().into_owned());
                Ok(())
            },
        )?;
        let expected_specs: Vec<_> = packages.iter().map(|package| format!("{}@{VERSION}", package.name)).collect();
        assert_eq!(checked, expected_specs);
        let expected_files: Vec<_> = packages[1..].iter().map(|package| package.file.as_str()).collect();
        assert_eq!(published, expected_files);
        assert!(published.ends_with(&["bald.tgz".into(), "bald-elf.tgz".into()]));
        assert_eq!(packages.len(), 18);
        assert!(validate_packages(&packages, directory.path(), SCOPE, VERSION, &["bald"]).is_err());
        assert!(validate_packages(&packages, directory.path(), SCOPE, VERSION, &release_frontends("")?).is_err());
        Ok(())
    }

    #[test]
    fn rejects_registry_errors_and_conflicting_bytes() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let frontends = release_frontends("")?;
        inventory(directory.path(), &frontends)?;
        let error = publish_packages(
            directory.path(),
            SCOPE,
            VERSION,
            "next",
            &frontends,
            |_| bail!("E401 unauthorized"),
            |_, _| panic!("must not publish"),
        )
        .expect_err("registry error");
        assert!(error.to_string().contains("E401"));
        let error = publish_packages(
            directory.path(),
            SCOPE,
            VERSION,
            "next",
            &frontends,
            |_| Ok(Some("sha512-different".into())),
            |_, _| panic!("must not publish"),
        )
        .expect_err("conflicting bytes");
        assert!(error.to_string().contains("different contents"));
        Ok(())
    }

    #[test]
    fn validates_tags_inventory_and_bytes_before_contacting_npm() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let frontends = release_frontends("")?;
        let mut packages = inventory(directory.path(), &frontends)?;
        assert!(validate_packages(&packages[1..], directory.path(), SCOPE, VERSION, &frontends).is_err());
        packages.reverse();
        assert!(validate_packages(&packages, directory.path(), SCOPE, VERSION, &frontends).is_err());
        packages.reverse();
        assert!(validate_packages(&packages, directory.path(), SCOPE, "1.0.0", &frontends).is_err());
        let error = publish_packages(
            directory.path(),
            SCOPE,
            VERSION,
            "latest",
            &frontends,
            |_| panic!("must not contact npm"),
            |_, _| panic!("must not publish"),
        )
        .expect_err("invalid tag");
        assert!(error.to_string().contains("prereleases use next"));
        fs::write(directory.path().join(&packages[0].file), "tampered")?;
        let error = publish_packages(
            directory.path(),
            SCOPE,
            VERSION,
            "next",
            &frontends,
            |_| panic!("must not contact npm"),
            |_, _| panic!("must not publish"),
        )
        .expect_err("tampered tarball");
        assert!(error.to_string().contains("integrity mismatch"));
        Ok(())
    }
}
