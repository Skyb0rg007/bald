use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::distribution::frontend_names;
use crate::files::{copy_tree, write_json};

#[derive(Deserialize)]
pub(crate) struct Metadata {
    pub(crate) target_directory: PathBuf,
    packages: Vec<Package>,
    workspace_members: HashSet<String>,
    resolve: Resolve,
}

#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    version: String,
    manifest_path: PathBuf,
    license_file: Option<PathBuf>,
    license: Option<String>,
    repository: Option<String>,
}

#[derive(Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    id: String,
    deps: Vec<Dependency>,
}

#[derive(Deserialize)]
struct Dependency {
    pkg: String,
    dep_kinds: Vec<DependencyKind>,
}

#[derive(Deserialize)]
struct DependencyKind {
    kind: Option<String>,
}

#[derive(Serialize)]
struct Notice<'a> {
    name: &'a str,
    version: &'a str,
    license: &'a Option<String>,
    repository: &'a Option<String>,
}

pub(crate) fn collect(metadata: &Metadata, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)?;
    let nodes: HashMap<_, _> = metadata.resolve.nodes.iter().map(|node| (node.id.as_str(), node)).collect();
    let mut pending: Vec<_> = metadata
        .packages
        .iter()
        .filter(|package| frontend_names().any(|name| name == package.name))
        .map(|package| package.id.as_str())
        .collect();
    let mut included = HashSet::new();
    while let Some(id) = pending.pop() {
        if !included.insert(id) {
            continue;
        }
        let node = nodes.get(id).with_context(|| format!("Missing Cargo resolve node for {id}"))?;
        pending.extend(
            node.deps
                .iter()
                .filter(|dep| dep.dep_kinds.iter().any(|entry| entry.kind.as_deref() != Some("dev")))
                .map(|dep| dep.pkg.as_str()),
        );
    }

    let mut inventory = Vec::new();
    for package in &metadata.packages {
        if !included.contains(package.id.as_str()) || metadata.workspace_members.contains(&package.id) {
            continue;
        }
        let directory = package.manifest_path.parent().context("Cargo manifest has no parent directory")?;
        let output = destination.join(format!("{}-{}", package.name, package.version));
        fs::create_dir_all(&output)?;
        let mut copied = false;
        if let Some(file) = &package.license_file {
            let file = directory.join(file);
            copy_tree(&file, &output.join(file.file_name().context("Expected a license filename")?))?;
            copied = true;
        }
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let file = entry.file_name();
            if file.to_string_lossy().split(['.', '_', '-']).any(|part| {
                ["license", "licenses", "licence", "licences", "copying", "notice", "copyright"]
                    .iter()
                    .any(|word| word.eq_ignore_ascii_case(part))
            }) {
                copy_tree(&entry.path(), &output.join(file))?;
                copied = true;
            }
        }
        ensure!(copied, "No license text found for {}@{}", package.name, package.version);
        inventory.push(Notice {
            name: &package.name,
            version: &package.version,
            license: &package.license,
            repository: &package.repository,
        });
    }
    write_json(&destination.join("dependencies.json"), &inventory)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use anyhow::Result;
    use serde_json::json;

    #[test]
    fn includes_build_dependencies_and_excludes_dev_dependencies() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut packages = vec![
            json!({"id": "root", "name": "bald", "version": "1.0.0", "manifest_path": root.path().join("Cargo.toml")}),
        ];
        let mut nodes = vec![json!({"id": "root", "deps": [
            {"pkg": "normal", "dep_kinds": [{"kind": null}]},
            {"pkg": "build", "dep_kinds": [{"kind": "build"}]},
            {"pkg": "dev", "dep_kinds": [{"kind": "dev"}]},
        ]})];
        for name in ["normal", "build", "dev"] {
            let directory = root.path().join(name);
            fs::create_dir(&directory)?;
            fs::write(directory.join("MIT-LICENSE"), name)?;
            packages.push(
                json!({"id": name, "name": name, "version": "1.0.0", "manifest_path": directory.join("Cargo.toml")}),
            );
            nodes.push(json!({"id": name, "deps": []}));
        }
        let metadata = serde_json::from_value(json!({
            "target_directory": root.path(), "packages": packages, "workspace_members": ["root"], "resolve": {"nodes": nodes},
        }))?;
        let output = root.path().join("notices");
        super::collect(&metadata, &output)?;
        assert_eq!(fs::read_to_string(output.join("normal-1.0.0/MIT-LICENSE"))?, "normal");
        assert_eq!(fs::read_to_string(output.join("build-1.0.0/MIT-LICENSE"))?, "build");
        assert!(!output.join("dev-1.0.0").exists());
        Ok(())
    }
}
