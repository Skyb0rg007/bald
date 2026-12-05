use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use bald_npm_build::distribution::{frontend_names, platform_targets};

use crate::npm;
use crate::plan::{ReleaseAsset, Versions, npm_tag, parse_version};

pub(crate) const INVENTORY: &str = "npm-release.json";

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

fn package_directories(
    frontends: &[&'static str],
) -> impl Iterator<Item = (String, &'static str, Option<&'static str>)> {
    frontends
        .iter()
        .flat_map(|&frontend| {
            platform_targets().map(move |(platform, target)| (format!("{frontend}-{platform}"), frontend, Some(target)))
        })
        .chain(frontends.iter().map(|&frontend| (frontend.to_owned(), frontend, None)))
}

fn tarball_path(directory: &Path, file: &str) -> Result<PathBuf> {
    let mut components = Path::new(file).components();
    ensure!(
        file.ends_with(".tgz")
            && file.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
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

pub(crate) fn pack(input: &Path, output: &Path, frontends: &[&'static str]) -> Result<()> {
    fs::create_dir_all(output)?;
    let output = std::path::absolute(output)?;
    let mut packages = Vec::new();
    // Publish order: all the native packages, then the installer packages.
    for (package, frontend, target) in package_directories(frontends) {
        let input = input.join(package);
        let manifest_path = input.join("package.json");
        let manifest: Manifest = serde_json::from_reader(File::open(&manifest_path)?)
            .with_context(|| format!("Reading {}", manifest_path.display()))?;
        let file = npm::pack(&input, &output)?;
        let packed = tarball_path(&output, &file)?;
        let file = if let Some(target) = target {
            let version = parse_version(&manifest.version, frontend)?;
            let asset = format!("{frontend}-{target}-v{version}.tgz");
            fs::rename(&packed, output.join(&asset))?;
            asset
        } else {
            file
        };
        let integrity = integrity(&output.join(&file))?;
        packages.push(Package { name: manifest.name, version: manifest.version, file, integrity });
    }
    let mut inventory = serde_json::to_vec_pretty(&packages)?;
    inventory.push(b'\n');
    fs::write(output.join(INVENTORY), inventory)?;
    Ok(())
}

fn validate_packages<'a>(
    packages: &[Package],
    scope: &str,
    versions: &'a Versions,
    check_tarball: impl Fn(&Package) -> Result<()>,
) -> Result<Vec<&'a Version>> {
    let frontends: Vec<_> = frontend_names().filter(|name| versions.contains_key(name)).collect();
    let expected: Vec<_> = package_directories(&frontends).collect();
    ensure!(
        packages.len() == expected.len(),
        "Release inventory must contain the selected packages' platform payloads followed by their installers"
    );
    let mut files = HashSet::with_capacity(packages.len());
    packages
        .iter()
        .zip(expected)
        .map(|(package, (name, frontend, _))| {
            let version = &versions[frontend];
            ensure!(package.name == format!("{scope}/{name}"), "Expected {scope}/{name}, found {}", package.name);
            ensure!(
                package.version == version.to_string(),
                "Expected {}@{version}, found version {}",
                package.name,
                package.version
            );
            ensure!(files.insert(&package.file), "Duplicate release tarball: {}", package.file);
            check_tarball(package)?;
            Ok(version)
        })
        .collect()
}

pub(crate) fn attached_versions(inventory: &[u8], scope: &str, assets: &[ReleaseAsset]) -> Result<Versions> {
    let packages: Vec<Package> = serde_json::from_slice(inventory).context("Reading attached npm release inventory")?;
    let prefix = format!("{scope}/");
    let versions: Versions = packages
        .iter()
        .filter_map(|package| {
            let name = package.name.strip_prefix(&prefix)?;
            let frontend = frontend_names().find(|&frontend| frontend == name)?;
            Some(parse_version(&package.version, frontend).map(|version| (frontend, version)))
        })
        .collect::<Result<_>>()?;
    validate_packages(&packages, scope, &versions, |package| {
        tarball_path(Path::new(""), &package.file)?;
        ensure!(assets.iter().any(|asset| asset.name == package.file), "Missing release asset: {}", package.file);
        Ok(())
    })?;
    Ok(versions)
}

fn publish_packages(
    directory: &Path,
    scope: &str,
    versions: &Versions,
    mut registry_integrity: impl FnMut(&str) -> Result<Option<String>>,
    mut publish: impl FnMut(&Path, &str) -> Result<()>,
) -> Result<()> {
    let directory = std::path::absolute(directory)?;
    let packages: Vec<Package> = serde_json::from_reader(File::open(directory.join(INVENTORY))?)?;
    let package_versions = validate_packages(&packages, scope, versions, |package| {
        let path = tarball_path(&directory, &package.file)?;
        ensure!(integrity(&path)? == package.integrity, "Tarball integrity mismatch: {}", package.file);
        Ok(())
    })?;
    let mut missing = Vec::new();
    for (package, version) in packages.into_iter().zip(package_versions) {
        let spec = format!("{}@{version}", package.name);
        if let Some(existing) = registry_integrity(&spec)? {
            ensure!(existing == package.integrity, "{spec} already exists with different contents");
            println!("Already published: {spec}");
        } else {
            missing.push((package.file, npm_tag(version)));
        }
    }
    for (file, tag) in missing {
        publish(&directory.join(file), tag)?;
    }
    Ok(())
}

pub(crate) fn publish(directory: &Path, scope: &str, versions: &Versions) -> Result<()> {
    publish_packages(directory, scope, versions, npm::registry_integrity, npm::publish)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use anyhow::{Result, bail};
    use bald_npm_build::distribution::frontend_names;
    use semver::Version;

    use super::{
        INVENTORY, Package, attached_versions, integrity, package_directories, publish_packages, validate_packages,
    };
    use crate::plan::{ReleaseAsset, Versions, decode_versions};

    const SCOPE: &str = "@bald-linker";

    fn all_versions() -> Versions {
        frontend_names().map(|name| (name, Version::new(1, 0, 0))).collect()
    }

    fn inventory(directory: &Path, versions: &Versions) -> Result<Vec<Package>> {
        let frontends: Vec<_> = frontend_names().filter(|name| versions.contains_key(name)).collect();
        let mut packages = Vec::new();
        for (package, frontend, _) in package_directories(&frontends) {
            let name = format!("{SCOPE}/{package}");
            let file = format!("{package}.tgz");
            let path = directory.join(&file);
            fs::write(&path, name.as_bytes())?;
            packages.push(Package {
                name,
                version: versions[frontend].to_string(),
                file,
                integrity: integrity(&path)?,
            });
        }
        fs::write(directory.join(INVENTORY), serde_json::to_vec(&packages)?)?;
        Ok(packages)
    }

    #[test]
    fn publishes_independent_versions_and_tags_after_their_payloads() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let versions = decode_versions(r#"{"bald":"1.0.2","bald-elf":"2.0.0-rc.1"}"#)?;
        let packages = inventory(directory.path(), &versions)?;
        let mut published = Vec::new();
        let mut checked = Vec::new();
        publish_packages(
            directory.path(),
            SCOPE,
            &versions,
            |spec| {
                checked.push(spec.to_owned());
                Ok((spec == format!("{}@1.0.2", packages[0].name)).then(|| packages[0].integrity.clone()))
            },
            |tarball, tag| {
                let file = tarball.file_name().expect("tarball filename").to_string_lossy().into_owned();
                assert_eq!(tag, if file.starts_with("bald-elf") { "next" } else { "latest" });
                published.push(file);
                Ok(())
            },
        )?;
        let expected_specs: Vec<_> =
            packages.iter().map(|package| format!("{}@{}", package.name, package.version)).collect();
        assert_eq!(checked, expected_specs);
        let expected_files: Vec<_> = packages[1..].iter().map(|package| package.file.as_str()).collect();
        assert_eq!(published, expected_files);
        assert!(published.ends_with(&["bald.tgz".into(), "bald-elf.tgz".into()]));
        assert_eq!(packages.len(), 18);
        let umbrella_only = decode_versions(r#"{"bald":"1.0.2"}"#)?;
        assert!(validate_packages(&packages, SCOPE, &umbrella_only, |_| Ok(())).is_err());
        assert!(validate_packages(&packages, SCOPE, &all_versions(), |_| Ok(())).is_err());
        let wrong_elf_version = decode_versions(r#"{"bald":"1.0.2","bald-elf":"2.0.0"}"#)?;
        assert!(validate_packages(&packages, SCOPE, &wrong_elf_version, |_| Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn an_attached_subset_recovers_its_own_versions() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let versions = decode_versions(r#"{"bald":"1.0.2","bald-elf":"2.0.0-rc.1"}"#)?;
        let mut packages = inventory(directory.path(), &versions)?;
        let mut assets: Vec<_> = packages.iter().map(|package| ReleaseAsset { name: package.file.clone() }).collect();
        let saved = fs::read(directory.path().join(INVENTORY))?;
        assert_eq!(attached_versions(&saved, SCOPE, &assets)?, versions);
        assert!(attached_versions(&saved, "@other", &assets).is_err());
        packages[0].file = packages[1].file.clone();
        assert!(attached_versions(&serde_json::to_vec(&packages)?, SCOPE, &assets).is_err());
        packages[0].file = "*.tgz".into();
        assert!(attached_versions(&serde_json::to_vec(&packages)?, SCOPE, &assets).is_err());
        assets.pop();
        assert!(attached_versions(&saved, SCOPE, &assets).unwrap_err().to_string().contains("Missing release asset"));
        Ok(())
    }

    #[test]
    fn rejects_registry_errors_and_conflicting_bytes() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let versions = all_versions();
        inventory(directory.path(), &versions)?;
        let error = publish_packages(
            directory.path(),
            SCOPE,
            &versions,
            |_| bail!("E401 unauthorized"),
            |_, _| panic!("must not publish"),
        )
        .expect_err("registry error");
        assert!(error.to_string().contains("E401"));
        let mut checked = 0;
        let error = publish_packages(
            directory.path(),
            SCOPE,
            &versions,
            |_| {
                checked += 1;
                Ok((checked == 2).then(|| "sha512-different".into()))
            },
            |_, _| panic!("must not publish"),
        )
        .expect_err("conflicting bytes");
        assert!(error.to_string().contains("already exists with different contents"));
        assert_eq!(checked, 2);
        Ok(())
    }

    #[test]
    fn validates_inventory_and_bytes_before_contacting_npm() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let versions = all_versions();
        let mut packages = inventory(directory.path(), &versions)?;
        assert!(validate_packages(&packages[1..], SCOPE, &versions, |_| Ok(())).is_err());
        packages.reverse();
        assert!(validate_packages(&packages, SCOPE, &versions, |_| Ok(())).is_err());
        packages.reverse();
        fs::write(directory.path().join(&packages[0].file), b"different contents")?;
        let error = publish_packages(
            directory.path(),
            SCOPE,
            &versions,
            |_| panic!("must not contact npm"),
            |_, _| panic!("must not publish"),
        )
        .expect_err("tampered tarball");
        assert!(error.to_string().contains("integrity mismatch"));
        Ok(())
    }
}
