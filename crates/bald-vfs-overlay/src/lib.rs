//! LLVM YAML overlays used to resolve COFF input and library filenames.
//! This returns the name reported by VFS status, as lld-link does before
//! opening the file through the ordinary filesystem.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail, ensure};
use std::path::{Component, Path, PathBuf};
use yaml_rust2::yaml::{Yaml, YamlLoader};

struct Entry {
    virtual_path: PathBuf,
    external_path: PathBuf,
    directory: bool,
    external_name: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Redirect {
    Fallthrough,
    Fallback,
    Only,
}

pub struct Overlay {
    entries: Vec<Entry>,
    case_sensitive: bool,
    redirect: Redirect,
    cwd: PathBuf,
}

impl Overlay {
    pub fn parse(text: &str, yaml_path: &Path) -> Result<Self> {
        let docs = YamlLoader::load_from_str(text).context("Invalid vfs overlay YAML")?;
        ensure!(
            docs.len() == 1,
            "Invalid vfs overlay: expected one document"
        );
        let doc = &docs[0];
        keys(
            doc,
            &[
                "version",
                "roots",
                "case-sensitive",
                "use-external-names",
                "root-relative",
                "overlay-relative",
                "fallthrough",
                "redirecting-with",
            ],
        )?;
        ensure!(
            doc["version"].as_i64() == Some(0) || doc["version"].as_str() == Some("0"),
            "Invalid vfs overlay: version must be 0"
        );
        let cwd = std::env::current_dir()?;
        let yaml_path = absolute(yaml_path, &cwd);
        let directory = yaml_path.parent().unwrap_or(&cwd);
        let root_base = match optional_string(doc, "root-relative")?.unwrap_or("cwd") {
            "cwd" => &cwd,
            "overlay-dir" => directory,
            other => bail!("Invalid vfs overlay root-relative: {other}"),
        };
        let external_names = boolean(doc, "use-external-names", true)?;
        let overlay_relative = boolean(doc, "overlay-relative", false)?;
        let redirect = match optional_string(doc, "redirecting-with")? {
            Some("fallthrough") => Redirect::Fallthrough,
            Some("fallback") => Redirect::Fallback,
            Some("redirect-only") => Redirect::Only,
            Some(other) => bail!("Invalid vfs overlay redirecting-with: {other}"),
            None if boolean(doc, "fallthrough", true)? => Redirect::Fallthrough,
            None => Redirect::Only,
        };
        let mut overlay = Self {
            entries: Vec::new(),
            case_sensitive: boolean(doc, "case-sensitive", !cfg!(windows))?,
            redirect,
            cwd: cwd.clone(),
        };
        for root in doc["roots"]
            .as_vec()
            .context("Invalid vfs overlay: roots must be a sequence")?
        {
            overlay.entry(
                root,
                root_base,
                directory,
                overlay_relative,
                external_names,
                0,
            )?;
        }
        Ok(overlay)
    }

    fn entry(
        &mut self,
        entry: &Yaml,
        parent: &Path,
        directory: &Path,
        relative: bool,
        external_names: bool,
        depth: usize,
    ) -> Result<()> {
        ensure!(
            depth < 128,
            "Invalid vfs overlay: directory nesting too deep"
        );
        let kind = string(entry, "type")?;
        let allowed: &[&str] = match kind {
            "directory" => &["type", "name", "contents"],
            "file" | "directory-remap" => {
                &["type", "name", "external-contents", "use-external-name"]
            }
            other => bail!("Invalid vfs overlay entry type: {other}"),
        };
        keys(entry, allowed)?;
        let name = string(entry, "name")?;
        ensure!(!name.is_empty(), "Invalid vfs overlay: empty entry name");
        let virtual_path = absolute(Path::new(name), parent);
        if kind == "directory" {
            for child in entry["contents"]
                .as_vec()
                .context("Invalid vfs overlay: directory needs contents")?
            {
                self.entry(
                    child,
                    &virtual_path,
                    directory,
                    relative,
                    external_names,
                    depth + 1,
                )?;
            }
        } else {
            let path = Path::new(string(entry, "external-contents")?);
            let external_path = if relative {
                let mut mapped = directory.to_path_buf();
                for component in path.components() {
                    if !matches!(component, Component::RootDir | Component::Prefix(_)) {
                        mapped.push(component);
                    }
                }
                normalize(&mapped)
            } else {
                absolute(path, &self.cwd)
            };
            self.entries.push(Entry {
                virtual_path,
                external_path,
                directory: kind == "directory-remap",
                external_name: boolean(entry, "use-external-name", external_names)?,
            });
        }
        Ok(())
    }

    /// The filename VFS status reports, or the original on a failed lookup.
    /// The caller still checks the ordinary filesystem, matching lld-link.
    pub fn resolve(&self, path: &Path, mut exists: impl FnMut(&Path) -> bool) -> PathBuf {
        if self.redirect == Redirect::Fallback && exists(path) {
            return path.to_path_buf();
        }
        let absolute = absolute(path, &self.cwd);
        let folded = self.fold(&absolute);
        let mut best: Option<(&Entry, usize)> = None;
        for entry in &self.entries {
            let prefix = self.fold(&entry.virtual_path);
            let matches = folded == prefix
                || entry.directory
                    && folded.strip_prefix(&prefix).is_some_and(|tail| {
                        prefix.ends_with(std::path::MAIN_SEPARATOR)
                            || tail.starts_with(std::path::MAIN_SEPARATOR)
                    });
            if matches && best.is_none_or(|(_, length)| prefix.len() > length) {
                best = Some((entry, prefix.len()));
            }
        }
        if let Some((entry, _)) = best {
            let mut external = entry.external_path.clone();
            if entry.directory {
                // Paths were normalized before matching; retain the caller's
                // casing in the suffix when the overlay is case-insensitive.
                for component in absolute
                    .components()
                    .skip(entry.virtual_path.components().count())
                {
                    external.push(component);
                }
            }
            if exists(&external) {
                return if entry.external_name {
                    external
                } else {
                    path.to_path_buf()
                };
            }
        }
        // On VFS failure lld-link tries the original name with sys::fs.
        // A redirect-only overlay therefore does not hide a real COFF input.
        path.to_path_buf()
    }

    fn fold(&self, path: &Path) -> String {
        let text = path.to_string_lossy();
        if self.case_sensitive {
            text.into_owned()
        } else {
            text.to_ascii_lowercase()
        }
    }
}

fn keys(value: &Yaml, allowed: &[&str]) -> Result<()> {
    let map = value
        .as_hash()
        .context("Invalid vfs overlay: expected a mapping")?;
    for key in map.keys() {
        let key = key
            .as_str()
            .context("Invalid vfs overlay: key must be a string")?;
        ensure!(
            allowed.contains(&key),
            "Invalid vfs overlay: unknown key {key}"
        );
    }
    Ok(())
}
fn optional_string<'a>(value: &'a Yaml, key: &str) -> Result<Option<&'a str>> {
    if value[key].is_badvalue() {
        return Ok(None);
    }
    value[key]
        .as_str()
        .map(Some)
        .with_context(|| format!("Invalid vfs overlay: {key} must be a string"))
}
fn string<'a>(value: &'a Yaml, key: &str) -> Result<&'a str> {
    optional_string(value, key)?.with_context(|| format!("Invalid vfs overlay: missing {key}"))
}
fn boolean(value: &Yaml, key: &str, default: bool) -> Result<bool> {
    if value[key].is_badvalue() {
        return Ok(default);
    }
    match (&value[key], value[key].as_str()) {
        (Yaml::Boolean(value), _) => Ok(*value),
        (_, Some("true")) => Ok(true),
        (_, Some("false")) => Ok(false),
        _ => bail!("Invalid vfs overlay: {key} must be a boolean"),
    }
}
fn absolute(path: &Path, base: &Path) -> PathBuf {
    normalize(&if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    })
}
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::Overlay;
    use std::path::{Path, PathBuf};

    #[test]
    fn malformed_and_unsupported_overlay_shapes_are_errors() {
        for text in [
            "version: 1\nroots: []",
            "version: 0\nroots: not-a-sequence",
            "version: 0\nunknown: true\nroots: []",
            "version: 0\ncase-sensitive: sometimes\nroots: []",
            "version: 0\nroot-relative: elsewhere\nroots: []",
            "version: 0\nroots: [{type: file, name: x}]",
            "version: 0\nroots: [{type: directory, name: x}]",
            "version: 0\nroots: [{type: unknown, name: x}]",
            "version: 0\nroots: [",
            "version: 0\nroots: []\n---\nversion: 0\nroots: []",
        ] {
            assert!(
                Overlay::parse(text, Path::new("overlay.yaml")).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn directory_remaps_preserve_suffixes_and_respect_redirect_precedence() {
        let cwd = std::env::current_dir().unwrap();
        let yaml = cwd.join("overlays/map.yaml");
        let virtual_file = cwd.join("overlays/sdk/sub/input.lib");
        let actual_file = cwd.join("overlays/real/sub/input.lib");
        for (mode, expected) in [
            ("fallthrough", &actual_file),
            ("fallback", &virtual_file),
            ("redirect-only", &actual_file),
        ] {
            let text = format!(
                "version: 0\nroot-relative: overlay-dir\noverlay-relative: true\nredirecting-with: {mode}\nroots: [{{type: directory-remap, name: sdk, external-contents: real}}]\n"
            );
            let overlay = Overlay::parse(&text, &yaml).unwrap();
            assert_eq!(
                overlay.resolve(&virtual_file, |p| p == virtual_file || p == actual_file),
                *expected
            );
            let neighbour = cwd.join("overlays/sdk-other/input.lib");
            assert_eq!(overlay.resolve(&neighbour, |_| true), neighbour);
            assert_eq!(overlay.resolve(&virtual_file, |_| false), virtual_file);
        }
    }

    #[test]
    fn virtual_status_names_do_not_leak_the_external_name() {
        let cwd = std::env::current_dir().unwrap();
        let text = "version: 0\ncase-sensitive: false\nroots: [{type: file, name: SDK/INPUT.LIB, use-external-name: false, external-contents: real.lib}]";
        let overlay = Overlay::parse(text, &cwd.join("map.yaml")).unwrap();
        let input = PathBuf::from("sdk/input.lib");
        let actual = cwd.join("real.lib");
        assert_eq!(overlay.resolve(&input, |p| p == actual), input);
    }
}
