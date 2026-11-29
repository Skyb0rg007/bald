mod npm;
mod plan;
mod release;

use std::env;
use std::io::Write;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::{fs, str};

use anyhow::{Context, Result, bail};

const FRONTENDS: [&str; 5] = ["bald", "bald-elf", "bald-macho", "bald-pe", "bald-wasm"];
const PLATFORMS: [&str; 7] = [
    "linux-x64-gnu",
    "linux-arm64-gnu",
    "linux-x64-musl",
    "linux-arm64-musl",
    "darwin-x64",
    "darwin-arm64",
    "win32-x64",
];

fn run_plan(release_json: &Path) -> Result<()> {
    let tag = env::var("RELEASE_TAG").context("RELEASE_TAG is required")?;
    let output_path = env::var_os("GITHUB_OUTPUT").context("GITHUB_OUTPUT is required")?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let release = serde_json::from_reader(fs::File::open(release_json)?)?;
    let (version, npm_tag) = plan::plan(&tag, &release, &root)?;
    let mut git = Command::new("git");
    git.args(["rev-parse", "HEAD"]).current_dir(root);
    let sha = npm::checked_output(&mut git)?;
    let mut output = fs::OpenOptions::new().append(true).create(true).open(output_path)?;
    writeln!(output, "version={version}\nnpm_tag={npm_tag}\nsha={}", str::from_utf8(&sha)?.trim())?;
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode, input] if mode == "plan" => run_plan(input.as_ref()),
        [mode, input, output] if mode == "pack" => release::pack(input.as_ref(), output.as_ref()),
        [mode, directory, scope, version, tag] if mode == "publish" => {
            let scope = scope.to_str().context("Scope must be UTF-8")?;
            let version = version.to_str().context("Version must be UTF-8")?;
            let tag = tag.to_str().context("npm tag must be UTF-8")?;
            release::publish(directory.as_ref(), scope, version, tag)
        }
        _ => bail!("Usage: bald-npm-release plan RELEASE_JSON | pack INPUT OUTPUT | publish DIR SCOPE VERSION TAG"),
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
