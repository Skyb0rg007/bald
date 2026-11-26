//! Read an overlay as LLVM's `RedirectingFileSystemParser` does: in one pass
//! over LLVM's lazy YAML walk. A walk can end early without a diagnostic
//! (LLVM's scanner drops a malformed verbatim tag that way, along with the
//! lookahead before it), and LLVM then uses what it had read. So a root or
//! setting after that point never takes effect, and a setting that applies
//! to roots only applies to the roots read after it.
use crate::Redirect;
use anyhow::{Context, Result, bail, ensure};
use bald_llvm_yaml::{NodeId, NodeKind, Stream};
use std::borrow::Cow;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Directory,
    DirectoryRemap,
}

pub(crate) struct Entry<'a> {
    pub kind: Kind,
    pub name: Cow<'a, str>,
    pub contents: Option<Vec<Entry<'a>>>,
    pub external_contents: Option<Cow<'a, str>>,
    pub use_external_name: Option<bool>,
}

#[derive(Default)]
pub(crate) struct Document<'a> {
    pub case_sensitive: Option<bool>,
    pub use_external_names: Option<bool>,
    pub redirect: Option<Redirect>,
    /// `root-relative: overlay-dir`, as it was when the roots were read.
    pub roots_from_overlay_dir: bool,
    /// `overlay-relative`, as it was when the roots were read.
    pub overlay_relative: bool,
    pub roots: Vec<Entry<'a>>,
}

const DOCUMENT_KEYS: [&str; 8] = [
    "version",
    "roots",
    "case-sensitive",
    "use-external-names",
    "root-relative",
    "overlay-relative",
    "fallthrough",
    "redirecting-with",
];
const ENTRY_KEYS: [&str; 5] = ["name", "type", "contents", "external-contents", "use-external-name"];

pub(crate) fn read(text: &str) -> Result<Document<'_>> {
    let mut stream = Stream::new(text);
    stream.next_document();
    let root = stream.root().filter(|&root| stream.kind(root) == NodeKind::Mapping);
    let result = root.context("Invalid vfs overlay: expected a mapping").and_then(|root| document(&mut stream, root));
    match stream.error() {
        Some(error) => bail!("Invalid vfs overlay YAML: {error}"),
        None => result,
    }
}

fn document<'a>(stream: &mut Stream<'a>, root: NodeId) -> Result<Document<'a>> {
    let mut document = Document::default();
    let mut seen = [false; DOCUMENT_KEYS.len()];
    let (mut overlay_dir, mut overlay_relative) = (false, false);
    while let Some(entry) = stream.next(root) {
        let (key, value) = field(stream, entry, &DOCUMENT_KEYS, &mut seen)?;
        match key {
            "version" => ensure!(version(&string(stream, value, key)?), "Invalid vfs overlay: version must be 0"),
            "roots" => {
                let roots = sequence(stream, value, key)?;
                (document.roots_from_overlay_dir, document.overlay_relative) = (overlay_dir, overlay_relative);
                while let Some(root) = stream.next(roots) {
                    document.roots.push(read_entry(stream, root)?);
                }
            }
            "case-sensitive" => document.case_sensitive = Some(boolean(stream, value, key)?),
            "use-external-names" => document.use_external_names = Some(boolean(stream, value, key)?),
            "overlay-relative" => overlay_relative = boolean(stream, value, key)?,
            "root-relative" => {
                let kind = string(stream, value, key)?;
                overlay_dir = match kind.to_ascii_lowercase().as_str() {
                    "cwd" => false,
                    "overlay-dir" => true,
                    _ => bail!("Invalid vfs overlay root-relative: {kind}"),
                };
            }
            "fallthrough" | "redirecting-with" => {
                ensure!(
                    !(seen[6] && seen[7]),
                    "Invalid vfs overlay: fallthrough and redirecting-with are mutually exclusive"
                );
                document.redirect = Some(if key == "fallthrough" {
                    if boolean(stream, value, key)? { Redirect::Fallthrough } else { Redirect::Only }
                } else {
                    let kind = string(stream, value, key)?;
                    match kind.to_ascii_lowercase().as_str() {
                        "fallthrough" => Redirect::Fallthrough,
                        "fallback" => Redirect::Fallback,
                        "redirect-only" => Redirect::Only,
                        _ => bail!("Invalid vfs overlay redirecting-with: {kind}"),
                    }
                });
            }
            _ => unreachable!("field() admits only known keys"),
        }
    }
    ensure!(!stream.failed(), "Invalid vfs overlay YAML");
    ensure!(seen[0], "Invalid vfs overlay: missing version");
    ensure!(seen[1], "Invalid vfs overlay: missing roots");
    Ok(document)
}

fn read_entry<'a>(stream: &mut Stream<'a>, node: NodeId) -> Result<Entry<'a>> {
    ensure!(stream.kind(node) == NodeKind::Mapping, "Invalid vfs overlay: expected a mapping");
    let mut seen = [false; ENTRY_KEYS.len()];
    let (mut kind, mut name, mut contents, mut external_contents, mut use_external_name) =
        (None, None, None, None, None);
    while let Some(entry) = stream.next(node) {
        let (key, value) = field(stream, entry, &ENTRY_KEYS, &mut seen)?;
        match key {
            "name" => name = Some(string(stream, value, key)?),
            "type" => {
                let text = string(stream, value, key)?;
                kind = Some(match text.as_ref() {
                    "file" => Kind::File,
                    "directory" => Kind::Directory,
                    "directory-remap" => Kind::DirectoryRemap,
                    _ => bail!("Invalid vfs overlay entry type: {text}"),
                });
            }
            "contents" | "external-contents" => {
                ensure!(!(seen[2] && seen[3]), "Invalid vfs overlay: conflicting contents");
                if key == "contents" {
                    let children = sequence(stream, value, key)?;
                    let mut entries = Vec::new();
                    while let Some(child) = stream.next(children) {
                        entries.push(read_entry(stream, child)?);
                    }
                    contents = Some(entries);
                } else {
                    external_contents = Some(string(stream, value, key)?);
                }
            }
            "use-external-name" => use_external_name = Some(boolean(stream, value, key)?),
            _ => unreachable!("field() admits only known keys"),
        }
    }
    ensure!(!stream.failed(), "Invalid vfs overlay YAML");
    Ok(Entry {
        kind: kind.context("Invalid vfs overlay: missing type")?,
        name: name.context("Invalid vfs overlay: missing name")?,
        contents,
        external_contents,
        use_external_name,
    })
}

/// A mapping entry's key, which must be one of `keys` and new, and its value.
fn field<'k>(
    stream: &mut Stream<'_>,
    entry: NodeId,
    keys: &[&'k str],
    seen: &mut [bool],
) -> Result<(&'k str, Option<NodeId>)> {
    let node = stream.key(entry);
    let key = string(stream, node, "key")?;
    let index = keys
        .iter()
        .position(|known| *known == key)
        .with_context(|| format!("Invalid vfs overlay: unknown key {key}"))?;
    ensure!(!seen[index], "Invalid vfs overlay: duplicate key {key}");
    seen[index] = true;
    Ok((keys[index], stream.value(entry)))
}

/// LLVM's schema reads plain and quoted scalars only: not block scalars,
/// aliases or empty nodes.
fn string<'a>(stream: &mut Stream<'a>, node: Option<NodeId>, what: &str) -> Result<Cow<'a, str>> {
    let node = node.filter(|&node| stream.kind(node) == NodeKind::Scalar);
    node.and_then(|node| stream.scalar(node)).with_context(|| format!("Invalid vfs overlay: {what} must be a string"))
}

fn sequence(stream: &Stream<'_>, node: Option<NodeId>, what: &str) -> Result<NodeId> {
    node.filter(|&node| stream.kind(node) == NodeKind::Sequence)
        .with_context(|| format!("Invalid vfs overlay: {what} must be a sequence"))
}

fn boolean(stream: &mut Stream<'_>, node: Option<NodeId>, what: &str) -> Result<bool> {
    let text = string(stream, node, what)?;
    if ["true", "on", "yes"].iter().any(|v| text.eq_ignore_ascii_case(v)) || text == "1" {
        Ok(true)
    } else if ["false", "off", "no"].iter().any(|v| text.eq_ignore_ascii_case(v)) || text == "0" {
        Ok(false)
    } else {
        bail!("Invalid vfs overlay: {what} must be a boolean")
    }
}

/// LLVM's `getAsInteger<int>(10)` of a version that must then be 0.
fn version(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    !digits.is_empty() && digits.bytes().all(|b| b == b'0')
}
