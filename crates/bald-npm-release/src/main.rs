mod npm;
mod plan;
mod release;

use std::env;
use std::io::Write;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::{fs, str};

use anyhow::{Context, Result, bail};
use bald_npm_build::distribution::release_frontends;
use bald_npm_build::{native, prepare};

fn selected_frontends() -> Result<Vec<&'static str>> {
    let selection = env::var_os("NPM_RELEASE_PACKAGES").unwrap_or_default();
    release_frontends(selection.to_str().context("NPM_RELEASE_PACKAGES must be UTF-8")?)
}

fn run_plan(release_json: Option<&Path>, automatic: bool) -> Result<()> {
    let output_path = env::var_os("GITHUB_OUTPUT").context("GITHUB_OUTPUT is required")?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (version, npm_tag, frontends) = if let Some(release_json) = release_json {
        let tag = env::var("RELEASE_TAG").context("RELEASE_TAG is required")?;
        let release = serde_json::from_reader(fs::File::open(release_json)?)?;
        let frontends = if automatic { None } else { Some(selected_frontends()?) };
        plan::plan(&tag, &release, &root, frontends)?
    } else {
        let frontends = selected_frontends()?;
        (plan::verify(&root, &frontends)?, "", frontends)
    };
    let mut git = Command::new("git");
    git.args(["rev-parse", "HEAD"]).current_dir(root);
    let sha = npm::checked_output(&mut git)?;
    let mut output = fs::OpenOptions::new().append(true).create(true).open(output_path)?;
    writeln!(
        output,
        "version={version}\nnpm_tag={npm_tag}\nsha={}\npackages={}",
        str::from_utf8(&sha)?.trim(),
        frontends.join(",")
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
        [mode, directory, scope, version, tag] if mode == "publish" => {
            let scope = scope.to_str().context("Scope must be UTF-8")?;
            let version = version.to_str().context("Version must be UTF-8")?;
            let tag = tag.to_str().context("npm tag must be UTF-8")?;
            release::publish(directory.as_ref(), scope, version, tag, &selected_frontends()?)
        }
        _ => bail!(
            "Usage: bald-npm-release plan RELEASE_JSON | plan-auto RELEASE_JSON | verify | build PLATFORM | prepare --version VERSION --artifacts DIR --output DIR --platform KEY ... | pack INPUT OUTPUT | publish DIR SCOPE VERSION TAG"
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
