use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use bald_npm_build::distribution::frontend_names;
use semver::Version;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GitHubRelease {
    pub(crate) tag_name: String,
    is_draft: bool,
    is_prerelease: bool,
    #[serde(default)]
    pub(crate) assets: Vec<ReleaseAsset>,
}

#[derive(Deserialize)]
pub(crate) struct ReleaseAsset {
    pub(crate) name: String,
}

impl GitHubRelease {
    pub(crate) fn version(&self, tag: &str) -> Result<Version> {
        let version = Version::parse(tag.strip_prefix('v').unwrap_or(tag))
            .context("Release tag must be an exact SemVer version, optionally prefixed with v")?;
        ensure!(version.build.is_empty(), "Release tag must be an exact SemVer version without build metadata");
        ensure!(self.tag_name == tag && !self.is_draft, "Select a published GitHub release for this exact tag");
        ensure!(
            self.is_prerelease == !version.pre.is_empty(),
            "GitHub prerelease status must match the SemVer prerelease suffix"
        );
        Ok(version)
    }
}

pub(crate) type Versions = BTreeMap<&'static str, Version>;

pub(crate) fn npm_tag(version: &Version) -> &'static str {
    if version.pre.is_empty() { "latest" } else { "next" }
}

pub(crate) fn check_bald(versions: &Versions, release: &Version) -> Result<()> {
    let bald = versions.get("bald").context("The release selection must include bald")?;
    ensure!(bald == release, "bald Cargo version {bald} does not match release {release}");
    Ok(())
}

pub(crate) fn select_changed(versions: &mut Versions, previous: &Versions) {
    versions.retain(|name, version| previous.get(name).is_none_or(|old| &*version > old));
}

pub(crate) fn read_versions(root: &Path, frontends: &[&'static str]) -> Result<Versions> {
    frontends
        .iter()
        .map(|&name| {
            let path = root.join("crates").join(name).join("Cargo.toml");
            let manifest = fs::read_to_string(&path).with_context(|| format!("Reading {}", path.display()))?;
            Ok((name, manifest_version(&manifest, name)?))
        })
        .collect()
}

pub(crate) fn manifest_version(cargo: &str, frontend: &str) -> Result<Version> {
    let version = cargo
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            if key.trim() != "version" {
                return None;
            }
            value.trim_start().strip_prefix('"')?.split_once('"').map(|(value, _)| value)
        })
        .with_context(|| format!("{frontend} Cargo version is missing"))?;
    parse_version(version, frontend)
}

pub(crate) fn parse_version(version: &str, frontend: &str) -> Result<Version> {
    let version =
        Version::parse(version).with_context(|| format!("{frontend} must declare an exact SemVer version"))?;
    ensure!(version.build.is_empty(), "{frontend} version must have no build metadata");
    Ok(version)
}

pub(crate) fn decode_versions(json: &str) -> Result<Versions> {
    let versions: BTreeMap<String, String> = serde_json::from_str(json).context("Reading package versions")?;
    ensure!(versions.contains_key("bald"), "The release selection must include bald");
    versions
        .iter()
        .map(|(name, version)| {
            let frontend = frontend_names()
                .find(|frontend| *frontend == name)
                .with_context(|| format!("Unknown package: {name}"))?;
            Ok((frontend, parse_version(version, frontend)?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use semver::Version;

    use super::{GitHubRelease, check_bald, decode_versions, select_changed};

    #[test]
    fn validates_stable_and_prerelease_tags() -> Result<()> {
        let mut release =
            GitHubRelease { tag_name: "v1.0.0".into(), is_draft: false, is_prerelease: false, assets: vec![] };
        assert_eq!(release.version("v1.0.0")?, Version::new(1, 0, 0));
        assert!(release.version("1.0.0").is_err());
        release.is_draft = true;
        assert!(release.version("v1.0.0").is_err());
        release.is_draft = false;
        release.is_prerelease = true;
        assert!(release.version("v1.0.0").is_err());
        release.tag_name = "v1.0.0-rc.1".into();
        assert_eq!(release.version("v1.0.0-rc.1")?.to_string(), "1.0.0-rc.1");
        Ok(())
    }

    #[test]
    fn selects_increased_versions_independently_and_checks_the_umbrella_tag() -> Result<()> {
        let previous = decode_versions(r#"{"bald":"1.0.1","bald-elf":"1.2.0","bald-pe":"1.0.0","bald-wasm":"1.1.0"}"#)?;
        let mut current =
            decode_versions(r#"{"bald":"1.0.2","bald-elf":"2.0.0","bald-pe":"1.0.0","bald-wasm":"1.0.0"}"#)?;
        check_bald(&current, &Version::new(1, 0, 2))?;
        assert!(check_bald(&current, &Version::new(2, 0, 0)).is_err());
        select_changed(&mut current, &previous);
        assert_eq!(current, decode_versions(r#"{"bald":"1.0.2","bald-elf":"2.0.0"}"#)?);
        Ok(())
    }

    #[test]
    fn rejects_invalid_tags_and_package_versions() {
        for tag in ["main", "v01.0.0", "v1.0.0+build", "v1.0.0-01", "v1.0.0\ninjected=x"] {
            let release = GitHubRelease { tag_name: tag.into(), is_draft: false, is_prerelease: false, assets: vec![] };
            assert!(release.version(tag).is_err());
        }
        for json in [r#"{"bald":"1.0.0+build"}"#, r#"{"bald":"v1.0.0"}"#, r#"{"bald":"1.0.0","unknown":"1.0.0"}"#, "{}"]
        {
            assert!(decode_versions(json).is_err(), "{json}");
        }
    }
}
