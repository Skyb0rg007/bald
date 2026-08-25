use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use bald_args_types::*;
use bald_args_values::{fnv1a, parse_remap_rule};

/// The symbol names in a `--retain-symbols-file`, one per line.
/// Every non-object file the command line made the linker read. `--reproduce`
/// has to put them in the tar and `--dependency-file` has to name them, and
/// they are opened here rather than by the input layer that records the rest.
static AUX_FILES: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

pub fn note_aux_file(path: impl Into<PathBuf>) {
    AUX_FILES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(path.into());
}

/// Take what has accumulated. Draining keeps a second `parse` in the same
/// process (the tests do this) from inheriting the first one's files.
pub fn take_aux_files() -> Vec<PathBuf> {
    std::mem::take(&mut *AUX_FILES.lock().unwrap_or_else(|p| p.into_inner()))
}

pub fn read_symbol_list(path: &str) -> Result<Vec<Vec<u8>>> {
    note_aux_file(path);
    let text =
        std::fs::read(path).with_context(|| format!("reading --retain-symbols-file {path}"))?;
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
    path: &str,
    rules: &mut Vec<(String, String)>,
    aux_hash: &mut u64,
) -> Result<()> {
    note_aux_file(path);
    let text =
        std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("cannot read {path}: {e}"))?;
    *aux_hash = aux_hash.rotate_left(7) ^ fnv1a(text.as_bytes());
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if !line.is_empty() {
            rules.push(parse_remap_rule(line)?);
        }
    }
    Ok(())
}

pub struct LinkerScriptState<'a> {
    pub sections: &'a mut Option<std::sync::Arc<bald_script::Sections>>,
    pub entry: &'a mut Option<String>,
    pub lib_dirs: &'a mut Vec<PathBuf>,
    pub aux_hash: &'a mut u64,
    pub format: &'a mut Option<String>,
    pub output: &'a mut Option<String>,
    pub startup: &'a mut Option<String>,
    pub externs: &'a mut Vec<String>,
    pub force_common: &'a mut bool,
    pub inhibit_common: &'a mut bool,
    pub version_text: &'a mut Vec<String>,
    pub no_cross_refs: &'a mut Vec<(bool, Vec<Vec<u8>>)>,
    pub inputs: &'a mut Vec<Input>,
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
    path: &'static str,
    mut state: LinkerScriptState<'_>,
    mode: ScriptInputMode,
) -> Result<()> {
    match load_linker_script(path, &mut state)? {
        ScriptInputs::None => {}
        // A file list and nothing else: hand the script itself to the input
        // expansion, which resolves the entries the way GNU ld does (script
        // directory, then the search path) and keeps AS_NEEDED scoped.
        ScriptInputs::WholeScript => state.inputs.push(Input {
            kind: InputKind::File(path),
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
            mode.whole_archive,
            mode.link_static,
        ),
    }
    Ok(())
}

/// What a `-T` script asks of the input list.
pub enum ScriptInputs {
    /// Nothing: no INPUT/GROUP entries.
    None,
    /// A file list and nothing else.
    WholeScript,
    /// A file list alongside a SECTIONS command. The script cannot be an
    /// input of its own then — reading it as one would reject it for the
    /// SECTIONS it carries — so its entries join the list directly.
    Entries(Vec<bald_script::ScriptInput>),
}

/// Read and parse a `-T` linker script, applying everything in it that is
/// not an input: the SECTIONS command, ENTRY, SEARCH_DIR.
pub fn load_linker_script(path: &str, state: &mut LinkerScriptState<'_>) -> Result<ScriptInputs> {
    note_aux_file(path);
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read linker script {path}: {e}"))?;
    // Like a version script: the null-link fast path must re-link when the
    // script's CONTENT changes, not only when its name does.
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
    let load = |name: &str| -> std::result::Result<String, String> {
        let direct = dir.join(name);
        let found = if direct.exists() {
            direct
        } else {
            dirs.iter()
                .map(|d| d.join(name))
                .find(|p| p.exists())
                .unwrap_or_else(|| PathBuf::from(name))
        };
        note_aux_file(&found);
        let text = std::fs::read_to_string(&found)
            .map_err(|e| format!("cannot read INCLUDEd script {}: {e}", found.display()))?;
        included.borrow_mut().push(fnv1a(text.as_bytes()));
        Ok(text)
    };
    let script = bald_script::Script::parse_with(&text, Some(&load))
        .map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    for h in included.into_inner() {
        *state.aux_hash = state.aux_hash.rotate_left(9) ^ h;
    }
    let has_sections = script.sections.is_some();
    if let Some(new) = script.sections {
        if state.sections.is_some() {
            bail!("{path}: a second linker script with a SECTIONS command");
        }
        *state.sections = Some(std::sync::Arc::new(new));
    }
    if let Some(e) = script.entry {
        state.entry.get_or_insert(e);
    }
    for dir in script.search_dirs {
        state.lib_dirs.push(PathBuf::from(dir));
    }
    if let Some(f) = script.output_format {
        state.format.get_or_insert(f);
    }
    if let Some(o) = script.output {
        state.output.get_or_insert(o);
    }
    state.externs.extend(script.externs);
    *state.force_common |= script.force_common;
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
            .map_err(|e| anyhow::anyhow!("{path}: VERSION: {e}"))?;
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
pub fn push_script_inputs(
    entries: Vec<bald_script::ScriptInput>,
    script_path: &str,
    inputs: &mut Vec<Input>,
    whole_archive: bool,
    link_static: bool,
) {
    let dir = Path::new(script_path).parent().unwrap_or(Path::new("."));
    for e in entries {
        let kind = match e.path.strip_prefix("-l") {
            Some(lib) => InputKind::Lib(lib.to_string()),
            None => {
                let local = dir.join(&e.path);
                let path = if local.exists() {
                    local.to_string_lossy().into_owned()
                } else {
                    e.path
                };
                InputKind::File(String::leak(path))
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
    path: &str,
    text_out: &mut Vec<String>,
    aux_hash: &mut u64,
) -> Result<()> {
    note_aux_file(path);
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read version script {path}: {e}"))?;
    // Fold the script's CONTENT into the aux hash: the null-link fast path
    // must re-link when the script changes even if the command line didn't.
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(text.as_bytes());
    // Parsed here only to report the error against the file it came from;
    // the accumulated text is parsed as one script below.
    bald_version_script::VersionScript::parse(&text).map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    text_out.push(text);
    Ok(())
}

pub fn load_dynamic_list(
    path: &str,
    list: &mut Option<bald_version_script::DynamicList>,
    aux_hash: &mut u64,
) -> Result<()> {
    note_aux_file(path);
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read dynamic list {path}: {e}"))?;
    // Same reasoning as a version script: the null-link fast path has to
    // re-link when the file's content changes, not only its name.
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(text.as_bytes());
    let patterns = bald_version_script::DynamicList::parse_file(&text)
        .map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    let list = list.get_or_insert_with(Default::default);
    for pattern in patterns {
        list.add(pattern);
    }
    Ok(())
}
