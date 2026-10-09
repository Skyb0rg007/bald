use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use bald_args_common::{Input, InputKind};
use bald_args_values::{fnv1a, parse_remap_rule};
use bald_error::{ErrorKind, ResultExt as _};

/// Where a named file is read: under the `--chroot` root when it is absolute.
/// The logical name is what the aux-file record and diagnostics keep.
fn chroot<'p, P: AsRef<Path> + ?Sized>(
    root: Option<&Path>,
    path: &'p P,
) -> std::borrow::Cow<'p, Path> {
    bald_chroot::resolve(root, path.as_ref())
}

pub fn read_symbol_list(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
) -> Result<Vec<Vec<u8>>> {
    aux_files.push(path.into());
    let text = std::fs::read(chroot(root, path))
        .with_context(|| format!("reading --retain-symbols-file {path}"))?;
    Ok(text
        .split(|&b| b == b'\n')
        // A `#` comment is lld's convention for the ordering file, and a
        // symbol name never starts with one.
        .filter(|line| !line.trim_ascii_start().starts_with(b"#"))
        .map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            line.iter()
                .position(|b| !b.is_ascii_whitespace())
                .map_or(&line[..0], |start| {
                    let end = line.iter().rposition(|b| !b.is_ascii_whitespace()).unwrap();
                    &line[start..=end]
                })
                .to_vec()
        })
        .filter(|name| !name.is_empty())
        .collect())
}

pub fn read_remap_file(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
    rules: &mut Vec<(String, String)>,
    aux_hash: &mut u64,
) -> Result<()> {
    aux_files.push(path.into());
    let text = std::fs::read_to_string(chroot(root, path))
        .with_context(|| format!("cannot read {path}"))?;
    *aux_hash = aux_hash.rotate_left(7) ^ fnv1a(text.as_bytes());
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if !line.is_empty() {
            rules.push(parse_remap_rule(line)?);
        }
    }
    Ok(())
}

pub struct LinkerScriptState<'a, 'arg> {
    pub sections: &'a mut Option<bald_script_sections::Sections>,
    pub entry: &'a mut Option<String>,
    pub lib_dirs: &'a mut Vec<PathBuf>,
    pub aux_hash: &'a mut u64,
    pub aux_files: &'a mut Vec<PathBuf>,
    pub targets: &'a mut Vec<String>,
    pub output: &'a mut Option<String>,
    pub startup: &'a mut Option<String>,
    pub externs: &'a mut Vec<String>,
    pub force_common: &'a mut bool,
    pub force_group_allocation: &'a mut bool,
    /// `--enable-linker-version` came before the script.
    pub linker_version: bool,
    pub inhibit_common: &'a mut bool,
    pub version_text: &'a mut Vec<String>,
    pub no_cross_refs: &'a mut Vec<(bool, Vec<Vec<u8>>)>,
    pub inputs: &'a mut Vec<Input<'arg>>,
    /// The link's `--chroot`, under which absolute names are read.
    pub root: Option<&'a Path>,
}

/// Positional input flags in effect where the script appeared.
#[derive(Clone, Copy)]
pub struct ScriptInputMode {
    pub as_needed: bool,
    pub whole_archive: bool,
    pub link_static: bool,
}

/// Read a `-T` linker script and apply all of it: the SECTIONS command and
/// ENTRY/SEARCH_DIR here, its INPUT/GROUP entries into the input list at the
/// position the option appeared.
pub fn apply_linker_script(
    path: &str,
    mut state: LinkerScriptState<'_, '_>,
    mode: ScriptInputMode,
) -> Result<()> {
    match load_linker_script(path, &mut state)? {
        ScriptInputs::None => {}
        // A file list and nothing else: hand the script itself to the input
        // expansion, which resolves the entries the way GNU ld does (script
        // directory, then the search path) and keeps AS_NEEDED scoped.
        ScriptInputs::WholeScript => state.inputs.push(Input {
            kind: InputKind::File(path.to_owned().into()),
            direct: false,
            as_needed: mode.as_needed,
            weak: false,
            whole_archive: mode.whole_archive,
            link_static: mode.link_static,
            binary: false,
            lazy: false,
        }),
        ScriptInputs::Entries(entries) => push_script_inputs(
            entries,
            path,
            state.inputs,
            state.root,
            mode.whole_archive,
            mode.link_static,
        ),
    }
    Ok(())
}

/// What a `-T` script asks of the input list.
enum ScriptInputs {
    /// Nothing: no INPUT/GROUP entries.
    None,
    /// A file list and nothing else.
    WholeScript,
    /// A file list alongside a SECTIONS command. The script cannot be an
    /// input of its own then — reading it as one would reject it for the
    /// SECTIONS it carries — so its entries join the list directly.
    Entries(Vec<bald_script_types::ScriptInput>),
}

/// Read and parse a `-T` linker script, applying everything in it that is
/// not an input: the SECTIONS command, ENTRY, SEARCH_DIR.
fn load_linker_script(path: &str, state: &mut LinkerScriptState<'_, '_>) -> Result<ScriptInputs> {
    let root = state.root;
    state.aux_files.push(path.into());
    let text = std::fs::read_to_string(chroot(root, path))
        .with_context(|| format!("cannot read linker script {path}"))?;
    // The null-link fast path must relink when the content changes.
    *state.aux_hash = state.aux_hash.rotate_left(9) ^ fnv1a(text.as_bytes());
    // `INCLUDE "file"` resolves against the including script's directory,
    // then the -L search path, as GNU ld resolves it. Included content is
    // folded into the aux hash too, so editing one re-links.
    let dir = Path::new(path)
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    let dirs = state.lib_dirs.clone();
    let included = std::cell::RefCell::new(Vec::<u64>::new());
    let included_files = std::cell::RefCell::new(Vec::<PathBuf>::new());
    let load = |name: &str| -> bald_error::Result<String> {
        let direct = dir.join(name);
        let found = if chroot(root, &direct).exists() {
            direct
        } else {
            dirs.iter()
                .map(|d| d.join(name))
                .find(|p| chroot(root, p).exists())
                .unwrap_or_else(|| PathBuf::from(name))
        };
        included_files.borrow_mut().push(found.clone());
        let text = std::fs::read_to_string(chroot(root, &found))
            .with_context(|| format!("cannot read INCLUDEd script {}", found.display()))
            .with_kind(ErrorKind::Environment)?;
        included.borrow_mut().push(fnv1a(text.as_bytes()));
        Ok(text)
    };
    let script = bald_script::parse_linking(&text, Some(&load), state.linker_version)
        .with_context(|| format!("failed to parse linker script {path}"))?;
    state.aux_files.extend(included_files.into_inner());
    for h in included.into_inner() {
        *state.aux_hash = state.aux_hash.rotate_left(9) ^ h;
    }
    let has_sections = script.sections.is_some();
    if let Some(new) = script.sections {
        if state.sections.is_some() {
            bail!("{path}: a second linker script with a SECTIONS command");
        }
        *state.sections = Some(new);
    }
    if let Some(e) = script.entry {
        state.entry.get_or_insert(e);
    }
    for dir in script.search_dirs {
        state.lib_dirs.push(PathBuf::from(dir));
    }
    state.targets.extend(script.target_constraints);
    if let Some(o) = script.output {
        state.output.get_or_insert(o);
    }
    state.externs.extend(script.externs);
    *state.force_common |= script.force_common;
    *state.force_group_allocation |= script.force_group_allocation;
    *state.inhibit_common |= script.inhibit_common;
    for group in script.no_cross_refs {
        state.no_cross_refs.push((
            group.to_only,
            group.sections.into_iter().map(|s| s.into_bytes()).collect(),
        ));
    }
    for text in script.version {
        // Same grammar as --version-script, and it merges with one.
        bald_version_script::VersionScript::parse(&text)
            .with_context(|| format!("{path}: VERSION"))?;
        state.version_text.push(text);
    }
    if let Some(file) = script.startup {
        state.startup.get_or_insert(file);
    }
    Ok(match (has_sections, script.inputs.is_empty()) {
        (_, true) => ScriptInputs::None,
        (false, false) => ScriptInputs::WholeScript,
        (true, false) => ScriptInputs::Entries(script.inputs),
    })
}

/// Turn a script's INPUT/GROUP entries into inputs. A `-lfoo` entry searches
/// like any other -l; a relative name resolves against the script's own
/// directory first, as GNU ld resolves it.
fn push_script_inputs<'arg>(
    entries: Vec<bald_script_types::ScriptInput>,
    script_path: &str,
    inputs: &mut Vec<Input<'arg>>,
    root: Option<&Path>,
    whole_archive: bool,
    link_static: bool,
) {
    let dir = Path::new(script_path).parent().unwrap_or(Path::new("."));
    for e in entries {
        let kind = match e.path.strip_prefix("-l") {
            Some(lib) => InputKind::Lib(lib.to_string()),
            None => {
                let local = dir.join(&e.path);
                let path = if chroot(root, &local).exists() {
                    local.to_string_lossy().into_owned()
                } else {
                    e.path
                };
                InputKind::File(path.into())
            }
        };
        inputs.push(Input {
            kind,
            direct: false,
            as_needed: e.as_needed,
            weak: false,
            whole_archive,
            link_static,
            binary: false,
            lazy: false,
        });
    }
}

/// Read a version script and add it to the link's version text. Several of
/// them accumulate — `--version-script` twice, or once beside a `VERSION`
/// command in a linker script — because the grammar is a list of version
/// nodes and ld merges them the same way.
pub fn load_version_script(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
    text_out: &mut Vec<String>,
    aux_hash: &mut u64,
) -> Result<()> {
    aux_files.push(path.into());
    let text = std::fs::read_to_string(chroot(root, path))
        .with_context(|| format!("cannot read version script {path}"))?;
    // The null-link fast path must relink when the content changes.
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(text.as_bytes());
    // Parsed here only to report the error against the file it came from;
    // the accumulated text is parsed as one script below.
    bald_version_script::VersionScript::parse(&text).with_context(|| path.to_string())?;
    text_out.push(text);
    Ok(())
}

pub fn load_dynamic_list(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
    list: &mut Option<bald_version_script::DynamicList>,
    aux_hash: &mut u64,
) -> Result<()> {
    aux_files.push(path.into());
    let text = std::fs::read_to_string(chroot(root, path))
        .with_context(|| format!("cannot read dynamic list {path}"))?;
    // The null-link fast path must relink when the content changes.
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(text.as_bytes());
    let patterns =
        bald_version_script::DynamicList::parse_file(&text).with_context(|| path.to_string())?;
    let list = list.get_or_insert_with(Default::default);
    for pattern in patterns {
        list.add(pattern);
    }
    Ok(())
}

/// `-Ttext=` and its kin place their section in a script's layout too, as
/// ld's address statements do, and name a segment `SEGMENT_START` reads;
/// `-Ttext-segment=` is that segment for "text-segment".
pub fn set_address_overrides(
    sections: &mut bald_script_sections::Sections,
    starts: &[(String, u64)],
    image_base: Option<u64>,
) {
    let segments = (starts.iter())
        .filter(|(name, _)| matches!(name.as_str(), ".text" | ".data" | ".bss"))
        .map(|(name, address)| (name[1..].to_string(), *address))
        .chain(image_base.map(|address| ("text-segment".to_string(), address)))
        .collect();
    sections.set_overrides(bald_script_decls::AddressOverrides {
        sections: starts.to_vec(),
        segments,
    });
}
