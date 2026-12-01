use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use bald_npm_build::distribution::frontend_names;
use semver::Version;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GitHubRelease {
    tag_name: String,
    is_draft: bool,
    is_prerelease: bool,
}

pub(crate) fn npm_tag(version: &Version) -> &'static str {
    if version.pre.is_empty() { "latest" } else { "next" }
}

pub(crate) fn plan(
    tag: &str,
    release: &GitHubRelease,
    root: &Path,
    frontends: Option<Vec<&'static str>>,
) -> Result<(Version, &'static str, Vec<&'static str>)> {
    let version_text = tag.strip_prefix('v').unwrap_or(tag);
    let version = Version::parse(version_text)
        .context("Release tag must be an exact SemVer version, optionally prefixed with v")?;
    ensure!(version.build.is_empty(), "Release tag must be an exact SemVer version without build metadata");
    ensure!(release.tag_name == tag && !release.is_draft, "Select a published GitHub release for this exact tag");
    ensure!(
        release.is_prerelease == !version.pre.is_empty(),
        "GitHub prerelease status must match the SemVer prerelease suffix"
    );
    let frontends = if let Some(frontends) = frontends {
        check_versions(root, &frontends, version_text)?;
        frontends
    } else {
        matching_frontends(root, version_text)?
    };
    let npm_tag = npm_tag(&version);
    Ok((version, npm_tag, frontends))
}

fn matching_frontends(root: &Path, version: &str) -> Result<Vec<&'static str>> {
    let mut frontends = Vec::new();
    for frontend in frontend_names() {
        let current = frontend_version(root, frontend)?;
        ensure!(
            frontend != "bald" || current == version,
            "bald Cargo version {current} does not match release {version}"
        );
        if current == version {
            frontends.push(frontend);
        }
    }
    Ok(frontends)
}

pub(crate) fn verify(root: &Path, frontends: &[&str]) -> Result<Version> {
    let current = frontend_version(root, "bald")?;
    let version = Version::parse(&current).context("bald must declare an exact SemVer version")?;
    ensure!(version.build.is_empty(), "Supply an exact SemVer version without build metadata");
    check_versions(root, frontends, &current)?;
    Ok(version)
}

fn frontend_version(root: &Path, frontend: &str) -> Result<String> {
    let manifest = root.join("crates").join(frontend).join("Cargo.toml");
    let cargo = fs::read_to_string(&manifest).with_context(|| format!("Reading {}", manifest.display()))?;
    cargo
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            if key.trim() != "version" {
                return None;
            }
            value.trim_start().strip_prefix('"')?.split_once('"').map(|(value, _)| value.to_owned())
        })
        .with_context(|| format!("{frontend} Cargo version is missing"))
}

fn check_versions(root: &Path, frontends: &[&str], version: &str) -> Result<()> {
    for frontend in frontends {
        let current = frontend_version(root, frontend)?;
        ensure!(current == version, "{frontend} Cargo version {current} does not match release {version}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use anyhow::Result;

    use super::{GitHubRelease, plan, verify};
    use bald_npm_build::distribution::{frontend_names, release_frontends};

    fn write_versions(root: &Path, version: &str) -> Result<()> {
        for frontend in frontend_names() {
            let directory = root.join("crates").join(frontend);
            fs::create_dir_all(&directory)?;
            fs::write(directory.join("Cargo.toml"), format!("[package]\nversion = \"{version}\"\n"))?;
        }
        Ok(())
    }

    #[test]
    fn plans_stable_and_prerelease_tags() -> Result<()> {
        let root = tempfile::tempdir()?;
        let frontends = release_frontends("")?;
        write_versions(root.path(), "1.0.0")?;
        let mut release = GitHubRelease { tag_name: "v1.0.0".into(), is_draft: false, is_prerelease: false };
        let (version, tag, selected) = plan("v1.0.0", &release, root.path(), Some(frontends.clone()))?;
        assert_eq!(version.to_string(), "1.0.0");
        assert_eq!(tag, "latest");
        assert_eq!(selected, frontends);
        assert!(plan("1.0.0", &release, root.path(), None).is_err());
        release.is_draft = true;
        assert!(plan("v1.0.0", &release, root.path(), None).is_err());
        release.is_draft = false;
        release.is_prerelease = true;
        assert!(plan("v1.0.0", &release, root.path(), None).is_err());
        release.tag_name = "v1.0.0-rc.1".into();
        assert!(plan("v1.0.0-rc.1", &release, root.path(), None).is_err());
        write_versions(root.path(), "1.0.0-rc.1")?;
        let (version, tag, selected) = plan("v1.0.0-rc.1", &release, root.path(), None)?;
        assert_eq!(version.to_string(), "1.0.0-rc.1");
        assert_eq!(tag, "next");
        assert_eq!(selected, frontends);
        Ok(())
    }

    #[test]
    fn subset_release_and_verification_allow_older_unselected_versions() -> Result<()> {
        let root = tempfile::tempdir()?;
        write_versions(root.path(), "1.0.0")?;
        let frontends = release_frontends("bald-elf, bald")?;
        assert_eq!(frontends, ["bald", "bald-elf"]);
        for invalid in ["bald-elf", "bald,bald", "bald,unknown", "bald,"] {
            assert!(release_frontends(invalid).is_err(), "{invalid}");
        }
        let release = GitHubRelease { tag_name: "v1.0.1".into(), is_draft: false, is_prerelease: false };
        for frontend in &frontends {
            fs::write(root.path().join("crates").join(frontend).join("Cargo.toml"), "version = \"1.0.1\"\n")?;
        }
        let (version, tag, selected) = plan("v1.0.1", &release, root.path(), None)?;
        assert_eq!(version.to_string(), "1.0.1");
        assert_eq!(tag, "latest");
        assert_eq!(selected, frontends);
        assert_eq!(plan("v1.0.1", &release, root.path(), Some(frontends.clone()))?.2, frontends);
        assert_eq!(plan("v1.0.1", &release, root.path(), Some(vec!["bald"]))?.2, ["bald"]);
        assert_eq!(verify(root.path(), &frontends)?.to_string(), "1.0.1");
        let all = release_frontends("")?;
        assert!(verify(root.path(), &all).is_err());
        assert!(plan("v1.0.1", &release, root.path(), Some(all)).is_err());
        fs::write(root.path().join("crates/bald/Cargo.toml"), "version = \"1.0.0\"\n")?;
        let error = plan("v1.0.1", &release, root.path(), None).expect_err("bald must match the release");
        assert!(error.to_string().contains("bald Cargo version 1.0.0 does not match release 1.0.1"));
        Ok(())
    }

    #[test]
    fn rejects_malformed_tags_before_reading_manifests() -> Result<()> {
        let root = tempfile::tempdir()?;
        for tag in ["main", "v01.0.0", "v1.0.0+build", "v1.0.0-01", "v1.0.0\ninjected=x", "v1.0.0\n"] {
            let release = GitHubRelease { tag_name: tag.into(), is_draft: false, is_prerelease: false };
            let error = plan(tag, &release, root.path(), None).expect_err("invalid SemVer");
            assert!(error.to_string().contains("SemVer"));
        }
        Ok(())
    }
}
