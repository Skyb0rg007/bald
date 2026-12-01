use std::process::Command;

use anyhow::{Context, Result};
use bald_npm_build::distribution::frontend_names;
use semver::Version;

use crate::npm::checked_output;
use crate::plan::{GitHubRelease, Versions, manifest_version};

pub(crate) fn attached_inventory(repo: &str, release: &GitHubRelease) -> Result<Option<Vec<u8>>> {
    let inventory = crate::release::INVENTORY;
    if !release.assets.iter().any(|asset| asset.name == inventory) {
        return Ok(None);
    }
    checked_output(Command::new("gh").args([
        "release",
        "download",
        "--repo",
        repo,
        "--pattern",
        inventory,
        "--output",
        "-",
        "--",
        &release.tag_name,
    ]))
    .map(Some)
}

pub(crate) fn previous_versions(repo: &str, current: &Version) -> Result<Versions> {
    let releases = checked_output(Command::new("gh").args([
        "api",
        "--paginate",
        &format!("repos/{repo}/releases?per_page=100"),
        "--jq",
        ".[] | {tagName: .tag_name, isDraft: .draft, isPrerelease: .prerelease}",
    ]))?;
    let Some(tag) = previous_tag(&releases, current)? else {
        return Ok(Versions::new());
    };
    println!("Comparing frontend versions with GitHub release {tag}");
    frontend_names()
        .map(|name| {
            let cargo = checked_output(Command::new("gh").args([
                "api",
                "-H",
                "Accept: application/vnd.github.raw+json",
                "--method",
                "GET",
                &format!("repos/{repo}/contents/crates/{name}/Cargo.toml"),
                "-f",
                &format!("ref=refs/tags/{tag}"),
            ]))
            .with_context(|| format!("Reading {name} Cargo manifest from release {tag}"))?;
            Ok((name, manifest_version(std::str::from_utf8(&cargo)?, name)?))
        })
        .collect()
}

fn previous_tag(releases: &[u8], current: &Version) -> Result<Option<String>> {
    let mut previous: Option<(Version, String)> = None;
    for release in serde_json::Deserializer::from_slice(releases).into_iter::<GitHubRelease>() {
        let release = release.context("Reading GitHub release history")?;
        if let Ok(version) = release.version(&release.tag_name)
            && &version < current
            && previous.as_ref().is_none_or(|(best, _)| &version > best)
        {
            previous = Some((version, release.tag_name));
        }
    }
    Ok(previous.map(|(_, tag)| tag))
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use semver::Version;

    use super::previous_tag;

    #[test]
    fn uses_the_highest_earlier_published_semver_release() -> Result<()> {
        let history = br#"
            {"tagName":"v1.0.3","isDraft":false,"isPrerelease":false}
            {"tagName":"v1.0.1","isDraft":false,"isPrerelease":false}
            {"tagName":"v1.0.2","isDraft":false,"isPrerelease":false}
            {"tagName":"v1.0.2-rc.2","isDraft":true,"isPrerelease":true}
            {"tagName":"v1.0.2-rc.1","isDraft":false,"isPrerelease":true}
            {"tagName":"nightly","isDraft":false,"isPrerelease":true}
        "#;
        assert_eq!(previous_tag(history, &Version::new(1, 0, 2))?.as_deref(), Some("v1.0.2-rc.1"));
        assert_eq!(previous_tag(history, &Version::parse("1.0.2-rc.1")?)?.as_deref(), Some("v1.0.1"));
        assert!(previous_tag(history, &Version::new(1, 0, 1))?.is_none());
        Ok(())
    }
}
