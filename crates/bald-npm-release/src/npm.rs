use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

#[derive(Deserialize)]
struct PackResult {
    filename: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PackResults {
    List([PackResult; 1]),
    Named(BTreeMap<String, PackResult>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RegistryIntegrity {
    Single(String),
    List([String; 1]),
}

fn npm() -> Result<Command> {
    if let Some(cli) =
        env::var_os("npm_execpath").map(PathBuf::from).filter(|path| path.ends_with("npm-cli.js") && path.is_file())
    {
        let mut command = Command::new("node");
        command.arg(cli);
        return Ok(command);
    }
    if !cfg!(windows) {
        return Ok(Command::new("npm"));
    }

    // Run npm's JS entry point directly to avoid parsing arguments in cmd.exe.
    let mut node = Command::new("node");
    let output = checked_output(node.args(["-p", "process.execPath"]))?;
    let executable = Path::new(std::str::from_utf8(&output)?.trim());
    let cli = executable
        .parent()
        .context("Cannot locate Node's installation directory")?
        .join("node_modules/npm/bin/npm-cli.js");
    ensure!(
        cli.is_file(),
        "Cannot locate npm-cli.js beside Node; run this tool through npm or install npm beside Node"
    );
    let mut command = Command::new("node");
    command.arg(cli);
    Ok(command)
}

pub(crate) fn checked_output(command: &mut Command) -> Result<Vec<u8>> {
    let output = command.output().with_context(|| format!("Running {command:?}"))?;
    if !output.status.success() {
        let details = if output.stderr.is_empty() { &output.stdout } else { &output.stderr };
        bail!("{command:?} failed: {}", String::from_utf8_lossy(details).trim());
    }
    Ok(output.stdout)
}

pub(crate) fn pack(input: &Path, output: &Path) -> Result<String> {
    let packed = checked_output(
        npm()?
            .args(["pack", "--json", "--ignore-scripts", "--offline", "--pack-destination"])
            .arg(output)
            .current_dir(input),
    )?;
    let result = match serde_json::from_slice(&packed).context("Reading npm pack output")? {
        PackResults::List([result]) => result,
        PackResults::Named(results) => {
            ensure!(results.len() == 1, "Expected exactly one result from npm pack");
            results.into_values().next().context("Missing npm pack result")?
        }
    };
    Ok(result.filename)
}

pub(crate) fn registry_integrity(spec: &str) -> Result<Option<String>> {
    let output = npm()?.args(["view", spec, "dist.integrity", "--json"]).output().context("Running npm view")?;
    if output.status.success() {
        let integrity: Option<RegistryIntegrity> =
            serde_json::from_slice(&output.stdout).context("Reading npm registry integrity")?;
        return Ok(integrity.map(|value| match value {
            RegistryIntegrity::Single(hash) | RegistryIntegrity::List([hash]) => hash,
        }));
    }
    if serde_json::from_slice::<serde_json::Value>(&output.stdout).is_ok_and(|value| value["error"]["code"] == "E404") {
        return Ok(None);
    }
    bail!("npm view {spec} failed: {}", String::from_utf8_lossy(&output.stderr).trim());
}

pub(crate) fn publish(tarball: &Path, tag: &str) -> Result<()> {
    let status = npm()?
        .arg("publish")
        .arg(tarball)
        .args(["--access", "public", "--ignore-scripts", "--tag", tag])
        .status()
        .context("Running npm publish")?;
    ensure!(status.success(), "npm publish {} failed with {status}", tarball.display());
    Ok(())
}
