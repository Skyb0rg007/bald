mod github;
mod npm;
mod plan;
mod release;

use std::collections::BTreeMap;
use std::env;
use std::io::Write;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::{fs, str};

use anyhow::{Context, Result, bail, ensure};
use bald_npm_build::distribution::{frontend_names, release_frontends};
use bald_npm_build::{native, prepare};
use semver::Version;

fn selected_frontends() -> Result<Vec<&'static str>> {
    let selection = env::var_os("NPM_RELEASE_PACKAGES").unwrap_or_default();
    release_frontends(selection.to_str().context("NPM_RELEASE_PACKAGES must be UTF-8")?)
}

fn run_plan(release_json: Option<&Path>, automatic: bool) -> Result<()> {
    let output_path = env::var_os("GITHUB_OUTPUT").context("GITHUB_OUTPUT is required")?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let frontends = if automatic { frontend_names().collect() } else { selected_frontends()? };
    let mut versions = plan::read_versions(&root, &frontends)?;
    let mut attached = false;
    if let Some(release_json) = release_json {
        let tag = env::var("RELEASE_TAG").context("RELEASE_TAG is required")?;
        let release: plan::GitHubRelease = serde_json::from_reader(fs::File::open(release_json)?)?;
        let version = release.version(&tag)?;
        plan::check_bald(&versions, &version)?;
        let repo = env::var("GH_REPO").context("GH_REPO is required")?;
        if let Some(inventory) = github::attached_inventory(&repo, &release)? {
            let scope = env::var("NPM_SCOPE").context("NPM_SCOPE is required")?;
            let selected = release::attached_versions(&inventory, &scope, &release.assets)?;
            plan::check_bald(&selected, &version)?;
            for (name, version) in &selected {
                ensure!(versions.get(name) == Some(version), "Attached {name}@{version} differs from the release plan");
            }
            if !automatic && env::var_os("NPM_RELEASE_PACKAGES").is_some_and(|value| !value.is_empty()) {
                ensure!(selected == versions, "The package selection differs from the attached npm release");
            }
            versions = selected;
            attached = true;
        } else if automatic {
            let previous = github::previous_versions(&repo, &version)?;
            plan::select_changed(&mut versions, &previous);
            ensure!(versions.contains_key("bald"), "The bald Cargo version must increase for each release");
        }
    }
    let packages = frontends.into_iter().filter(|name| versions.contains_key(name)).collect::<Vec<_>>().join(",");
    let versions = versions.into_iter().map(|(name, version)| (name, version.to_string())).collect::<BTreeMap<_, _>>();
    let versions = serde_json::to_string(&versions)?;
    let mut git = Command::new("git");
    git.args(["rev-parse", "HEAD"]).current_dir(root);
    let sha = npm::checked_output(&mut git)?;
    let mut output = fs::OpenOptions::new().append(true).create(true).open(output_path)?;
    writeln!(
        output,
        "sha={}\npackages={packages}\nversions={versions}\nattached={attached}",
        str::from_utf8(&sha)?.trim()
    )?;
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode, key] if mode == "build" => {
            native::build(key.to_str().context("Platform must be UTF-8")?, &selected_frontends()?)
        }
        [mode, args @ ..] if mode == "prepare" => prepare::prepare(args),
        [mode, input] if mode == "plan" || mode == "plan-auto" => run_plan(Some(input.as_ref()), mode == "plan-auto"),
        [mode] if mode == "verify" => run_plan(None, false),
        [mode, input, output] if mode == "pack" => {
            release::pack(input.as_ref(), output.as_ref(), &selected_frontends()?)
        }
        [mode, directory, scope, versions] if mode == "publish" => {
            let scope = scope.to_str().context("Scope must be UTF-8")?;
            let versions = plan::decode_versions(versions.to_str().context("Package versions must be UTF-8")?)?;
            release::publish(directory.as_ref(), scope, &versions)
        }
        [mode, directory, scope, version, tag] if mode == "publish" => {
            let scope = scope.to_str().context("Scope must be UTF-8")?;
            let version = Version::parse(version.to_str().context("Version must be UTF-8")?)
                .context("Supply an exact SemVer version")?;
            ensure!(version.build.is_empty(), "Supply a version without build metadata");
            ensure!(tag == plan::npm_tag(&version), "Stable releases use latest; prereleases use next");
            let versions = selected_frontends()?.into_iter().map(|name| (name, version.clone())).collect();
            release::publish(directory.as_ref(), scope, &versions)
        }
        _ => bail!(
            "Usage: bald-npm-release plan RELEASE_JSON | plan-auto RELEASE_JSON | verify | build PLATFORM | prepare (--version VERSION | --versions JSON) --artifacts DIR --output DIR --platform KEY ... | pack INPUT OUTPUT | publish DIR SCOPE VERSIONS_JSON"
        ),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::FAILURE
        }
    }
}
