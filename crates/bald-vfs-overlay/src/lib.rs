//! LLVM YAML overlays used to resolve COFF input and library filenames.
//! This returns the name reported by VFS status, as lld-link does before
//! opening the file through the ordinary filesystem.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, ensure};
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use yaml::Kind;

mod yaml;

struct Entry {
    virtual_path: PathBuf,
    external_path: PathBuf,
    directory: bool,
    external_name: bool,
    empty_child: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Redirect {
    Fallthrough,
    Fallback,
    Only,
}

// Directories merge at parse time; remaps and files retain encounter order.
#[derive(Default)]
struct Node {
    name: OsString,
    children: Vec<Node>,
    entry: Option<usize>,
}

impl Node {
    fn directory(&mut self, name: &OsStr) -> &mut Self {
        let index = self.children.iter().position(|n| n.entry.is_none() && n.name == name);
        let index = index.unwrap_or_else(|| {
            self.children.push(Node { name: name.to_owned(), ..Self::default() });
            self.children.len() - 1
        });
        &mut self.children[index]
    }

    fn insert(&mut self, path: &Path, entry: Option<usize>) {
        let mut components = path.components().peekable();
        let mut node = self;
        while let Some(component) = components.next() {
            let name = component.as_os_str();
            if components.peek().is_some() || entry.is_none() {
                node = node.directory(name);
            } else {
                node.children.push(Node { name: name.to_owned(), entry, children: Vec::new() });
            }
        }
    }

    fn empty_remap(&mut self, path: &Path, index: usize) {
        let mut node = self;
        for component in path.components() {
            node = node.directory(component.as_os_str());
        }
        node.children.push(Node { entry: Some(index), ..Self::default() });
    }

    // An earlier file also owns the path when traversal continues below it.
    fn lookup(&self, parts: &[&OsStr], sensitive: bool) -> Option<&Self> {
        for node in &self.children {
            if node.name.is_empty() && node.entry.is_some() {
                return Some(node);
            }
            if if sensitive {
                node.name == parts[0]
            } else {
                node.name.as_encoded_bytes().eq_ignore_ascii_case(parts[0].as_encoded_bytes())
            } {
                if node.entry.is_some() {
                    return Some(node);
                }
                if parts.len() > 1 {
                    if let Some(entry) = node.lookup(&parts[1..], sensitive) {
                        return Some(entry);
                    }
                } else {
                    return Some(node);
                }
            }
        }
        None
    }
}

pub struct Overlay {
    entries: Vec<Entry>,
    tree: Node,
    flat_files: bool,
    case_sensitive: bool,
    redirect: Redirect,
    cwd: PathBuf,
}

impl Overlay {
    pub fn parse(text: &str, yaml_path: &Path) -> Result<Self> {
        let document = yaml::read(text)?;
        let cwd = std::env::current_dir()?;
        let yaml_path = absolute(yaml_path, &cwd);
        let directory = yaml_path.parent().unwrap_or(&cwd);
        let root_base = if document.roots_from_overlay_dir { directory } else { &cwd };
        let external_names = document.use_external_names.unwrap_or(true);
        let mut overlay = Self {
            entries: Vec::new(),
            tree: Node::default(),
            flat_files: false,
            case_sensitive: document.case_sensitive.unwrap_or(!cfg!(windows)),
            redirect: document.redirect.unwrap_or(Redirect::Fallthrough),
            cwd: cwd.clone(),
        };
        let mut directories = Vec::new();
        for root in &document.roots {
            let relative = document.overlay_relative;
            overlay.entry(root, root_base, directory, relative, external_names, 0, true, &mut directories)?;
        }
        // Sibling files have no ancestor/descendant ambiguity. Keep their
        // parse/lookup cost flat; directory events require the ordered tree.
        let parent = overlay.entries.first().and_then(|e| e.virtual_path.parent());
        overlay.flat_files =
            directories.is_empty() && overlay.entries.iter().all(|e| !e.directory && e.virtual_path.parent() == parent);
        if !overlay.flat_files {
            let mut directories = directories.into_iter().peekable();
            for index in 0..=overlay.entries.len() {
                while directories.peek().is_some_and(|(at, _)| *at == index) {
                    let (_, path) = directories.next().unwrap();
                    overlay.tree.insert(&path, None);
                }
                if let Some(entry) = overlay.entries.get(index) {
                    if entry.empty_child {
                        overlay.tree.empty_remap(&entry.virtual_path, index);
                    } else {
                        overlay.tree.insert(&entry.virtual_path, Some(index));
                    }
                }
            }
        }
        Ok(overlay)
    }

    #[expect(clippy::too_many_arguments, reason = "bounded recursion carries parse-only directory encounter events")]
    fn entry(
        &mut self,
        entry: &yaml::Entry,
        parent: &Path,
        directory: &Path,
        relative: bool,
        external_names: bool,
        depth: usize,
        reachable: bool,
        directories: &mut Vec<(usize, PathBuf)>,
    ) -> Result<()> {
        ensure!(depth < 512, "Invalid vfs overlay: directory nesting exceeds 511 wrappers");
        let kind = entry.kind;
        ensure!(
            !(kind == Kind::Directory && entry.use_external_name.is_some()),
            "Invalid vfs overlay: use-external-name is not supported for directory entries"
        );
        ensure!(
            !(kind == Kind::DirectoryRemap && entry.contents.is_some()),
            "Invalid vfs overlay: contents is not supported for directory-remap entries"
        );
        let name = entry.name.as_ref();
        let reachable = reachable
            && (depth == 0 || contained(Path::new(name)))
            && !(name.is_empty() && (kind == Kind::File || (depth == 0 && kind == Kind::DirectoryRemap)));
        let virtual_path = absolute(Path::new(name), parent);
        let external_name = entry.use_external_name.unwrap_or(external_names);
        if kind == Kind::File
            && let Some(contents) = &entry.contents
        {
            for child in contents {
                self.entry(child, &virtual_path, directory, relative, external_names, depth + 1, false, directories)?;
            }
            if reachable {
                self.entries.push(Entry {
                    virtual_path,
                    external_path: PathBuf::new(),
                    directory: false,
                    external_name,
                    empty_child: false,
                });
            }
            return Ok(());
        }
        if kind == Kind::Directory {
            if reachable {
                directories.push((self.entries.len(), virtual_path.clone()));
            }
            if entry.external_contents.is_some() {
                return Ok(());
            }
            for child in entry.contents.as_ref().context("Invalid vfs overlay: directory needs contents")? {
                self.entry(
                    child,
                    &virtual_path,
                    directory,
                    relative,
                    external_names,
                    depth + 1,
                    reachable,
                    directories,
                )?;
            }
        } else {
            let path = Path::new(
                entry.external_contents.as_deref().context("Invalid vfs overlay: missing external-contents")?,
            );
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
            if !reachable {
                return Ok(());
            }
            self.entries.push(Entry {
                virtual_path,
                external_path,
                directory: kind == Kind::DirectoryRemap,
                external_name,
                empty_child: depth > 0 && name.is_empty(),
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
        if self.flat_files {
            let matched = self.entries.iter().find(|entry| {
                if self.case_sensitive {
                    absolute == entry.virtual_path
                } else {
                    absolute
                        .as_os_str()
                        .as_encoded_bytes()
                        .eq_ignore_ascii_case(entry.virtual_path.as_os_str().as_encoded_bytes())
                }
            });
            return if let Some(entry) = matched
                && entry.external_name
                && exists(&entry.external_path)
            {
                entry.external_path.clone()
            } else if matched.is_some_and(|entry| entry.external_name && entry.external_path.as_os_str().is_empty()) {
                PathBuf::new()
            } else {
                path.to_path_buf()
            };
        }
        let parts: Vec<_> = absolute.components().map(|c| c.as_os_str()).collect();
        if let Some(node) = self.tree.lookup(&parts, self.case_sensitive) {
            let Some(index) = node.entry else {
                return path.to_path_buf();
            };
            let entry = &self.entries[index];
            // A file match cannot be traversed as a directory.
            if !entry.directory && absolute.components().count() != entry.virtual_path.components().count() {
                return path.to_path_buf();
            }
            let mut external = entry.external_path.clone();
            if entry.directory {
                // Paths were normalized before matching; retain the caller's
                // casing in the suffix when the overlay is case-insensitive.
                for component in absolute.components().skip(entry.virtual_path.components().count()) {
                    external.push(component);
                }
            }
            if exists(&external) {
                return if entry.external_name { external } else { path.to_path_buf() };
            }
            if external.as_os_str().is_empty() && entry.external_name {
                return external;
            }
        }
        // On VFS failure lld-link tries the original name with sys::fs.
        // A redirect-only overlay therefore does not hide a real COFF input.
        path.to_path_buf()
    }
}

// LLVM recognizes Windows absolute root styles even on Unix hosts. Keeping
// their spelling separate prevents a cwd-prefixed native lookalike matching.
fn foreign_absolute(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'/' | b'\\'))
        || bytes.starts_with(b"\\\\")
}

// A normalized lookup cannot escape back into an enclosing directory node.
fn contained(path: &Path) -> bool {
    let name = path.as_os_str().as_encoded_bytes();
    // Ordinary child basenames cannot change directory ownership.
    if !name.iter().any(|b| matches!(b, b'/' | b'\\' | b':')) {
        return name != b"..";
    }
    let mut depth = 0;
    for component in path.components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => depth -= 1,
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => return false,
        }
    }
    true
}
fn absolute(path: &Path, base: &Path) -> PathBuf {
    normalize(&if path.is_absolute() || foreign_absolute(path) { path.to_path_buf() } else { base.join(path) })
}
#[expect(clippy::wildcard_enum_match_arm)]
fn normalize(path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        let bytes = path.as_os_str().as_encoded_bytes();
        // Already-normalized ordinary paths need one copy, rather than
        // rebuilding every component. Dot, duplicate and trailing separators
        // retain the component walk below.
        if (bytes.len() <= 1 || bytes.last() != Some(&b'/'))
            && bytes.first() != Some(&b'.')
            && !bytes.windows(2).any(|p| p[0] == b'/' && matches!(p[1], b'/' | b'.'))
        {
            return path.to_path_buf();
        }
    }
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
        ] {
            assert!(Overlay::parse(text, Path::new("overlay.yaml")).is_err(), "{text}");
        }
    }

    #[test]
    fn directory_remaps_preserve_suffixes_and_respect_redirect_precedence() {
        let cwd = std::env::current_dir().unwrap();
        let yaml = cwd.join("overlays/map.yaml");
        let virtual_file = cwd.join("overlays/sdk/sub/input.lib");
        let actual_file = cwd.join("overlays/real/sub/input.lib");
        for (mode, expected) in
            [("fallthrough", &actual_file), ("fallback", &virtual_file), ("redirect-only", &actual_file)]
        {
            let text = format!(
                "version: 0\nroot-relative: overlay-dir\noverlay-relative: true\nredirecting-with: {mode}\nroots: [{{type: directory-remap, name: sdk, external-contents: real}}]\n"
            );
            let overlay = Overlay::parse(&text, &yaml).unwrap();
            assert_eq!(overlay.resolve(&virtual_file, |p| p == virtual_file || p == actual_file), *expected);
            let neighbour = cwd.join("overlays/sdk-other/input.lib");
            assert_eq!(overlay.resolve(&neighbour, |_| true), neighbour);
            assert_eq!(overlay.resolve(&virtual_file, |_| false), virtual_file);
        }
    }

    #[test]
    fn overlapping_roots_follow_merged_directory_encounter_order() {
        let cwd = std::env::current_dir().unwrap();
        let remap = "{type: directory-remap, name: virt, external-contents: real}";
        let file = "{type: file, name: virt/entry.obj, external-contents: two.obj}";
        let directory =
            "{type: directory, name: virt, contents: [{type: file, name: entry.obj, external-contents: two.obj}]}";
        let unrelated =
            "{type: directory, name: virt, contents: [{type: file, name: other.obj, external-contents: other.obj}]}";
        for (roots, expected) in [
            (format!("{remap}, {file}"), "real/entry.obj"),
            (format!("{file}, {remap}"), "two.obj"),
            (format!("{remap}, {directory}"), "real/entry.obj"),
            (format!("{directory}, {remap}"), "two.obj"),
            // A later child merges into the earlier directory, before remap.
            (format!("{unrelated}, {remap}, {directory}"), "two.obj"),
        ] {
            let text = format!("version: 0\nroots: [{roots}]");
            let overlay = Overlay::parse(&text, &cwd.join("map.yaml")).unwrap();
            assert_eq!(overlay.resolve(Path::new("virt/entry.obj"), |_| true), cwd.join(expected), "{roots}");
        }
        let overlay = Overlay::parse(&format!("version: 0\nroots: [{remap}, {file}]"), &cwd.join("map.yaml")).unwrap();
        // A missing external remap must not expose the later file mapping.
        let input = Path::new("virt/entry.obj");
        assert_eq!(overlay.resolve(input, |p| p == cwd.join("two.obj")), input);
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
    #[cfg(unix)]
    #[test]
    fn normalized_paths_keep_dot_and_separator_semantics() {
        for (input, expected) in [
            ("/a/b.obj", "/a/b.obj"),
            ("/a//b", "/a/b"),
            ("/a/./b", "/a/b"),
            ("/a/c/../b", "/a/b"),
            ("./a", "a"),
            ("/", "/"),
            ("a/b/", "a/b"),
            ("/a/.hidden", "/a/.hidden"),
        ] {
            assert_eq!(super::normalize(Path::new(input)).as_os_str(), expected);
        }
    }
}
