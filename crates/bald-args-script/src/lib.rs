use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use bald_args_common::{Input, InputKind, NamedFilePosition};
use bald_args_defsym_order::append_assignments;
use bald_args_values::{fnv1a, parse_remap_bytes};
use bald_error::{ErrorKind, ResultExt as _};
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, SecCommand, Sections};

/// Where a named file is read: under the `--chroot` root when it is absolute.
/// The logical name is what the aux-file record and diagnostics keep.
fn chroot<'p, P: AsRef<Path> + ?Sized>(
    root: Option<&Path>,
    path: &'p P,
) -> std::borrow::Cow<'p, Path> {
    bald_chroot::resolve(root, path.as_ref())
}

/// Where ld reads a script, version script or dynamic list named on the
/// command line: the name as given, else the first `-L` directory (of those
/// before it) holding it. The choice folds into `aux_hash`: creating the
/// file elsewhere must not reuse a relink that read the other one.
fn find_command_file(
    root: Option<&Path>,
    path: &str,
    lib_dirs: &[PathBuf],
    aux_hash: &mut u64,
) -> String {
    let found = if Path::new(path).is_absolute() || chroot(root, path).exists() {
        None
    } else {
        (lib_dirs.iter())
            .map(|dir| dir.join(path))
            .find(|candidate| chroot(root, candidate).is_file())
    };
    let found = found.map_or_else(|| path.to_string(), |p| p.to_string_lossy().into_owned());
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(found.as_bytes());
    found
}

/// Whether `-R PATH` names a `--just-symbols` file: ld's rule is one stat,
/// an existing file is, anything else is an rpath. The answer folds into
/// `aux_hash`, so creating or removing the file must not reuse a relink
/// that took the other meaning.
pub fn r_is_just_symbols(root: Option<&Path>, path: &str, aux_hash: &mut u64) -> bool {
    let file = chroot(root, path).is_file();
    *aux_hash = aux_hash.rotate_left(13) ^ fnv1a(path.as_bytes()) ^ u64::from(file);
    file
}

/// ld.lld's reading of `--retain-symbols-file`: a version script exporting
/// the listed names and localizing every other symbol.
pub fn retain_symbols_version_script(names: &[Vec<u8>]) -> String {
    let quoted = names
        .iter()
        .map(|n| format!("\"{}\";", String::from_utf8_lossy(n)));
    format!("{{ global: {} local: *; }};", quoted.collect::<String>())
}

/// Read LLD line-based symbol/section lists, or GNU retain-file tokens.
pub fn read_symbol_list(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
    aux_hash: &mut u64,
    gnu_tokens: bool,
) -> Result<Vec<Vec<u8>>> {
    aux_files.push(path.into());
    let text =
        std::fs::read(chroot(root, path)).with_context(|| format!("reading symbol list {path}"))?;
    // The null-link fast path must relink when the content changes.
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(&text);
    let space = |b: &u8| b.is_ascii_whitespace() || *b == 0x0b;
    if gnu_tokens {
        return Ok(text
            .split(space)
            .filter(|name| !name.is_empty())
            .map(<[u8]>::to_vec)
            .collect());
    }
    Ok(text
        .split(|&b| b == b'\n')
        .map(|line| {
            line.iter()
                .position(|b| !space(b))
                .map_or(&line[..0], |start| {
                    let end = line.iter().rposition(|b| !space(b)).unwrap();
                    &line[start..=end]
                })
        })
        .filter(|name| !name.is_empty() && !name.starts_with(b"#"))
        .map(<[u8]>::to_vec)
        .collect())
}

pub fn read_remap_file(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
    rules: &mut Vec<(Vec<u8>, PathBuf)>,
    aux_hash: &mut u64,
) -> Result<()> {
    aux_files.push(path.into());
    let text = std::fs::read(chroot(root, path)).with_context(|| format!("cannot read {path}"))?;
    *aux_hash = aux_hash.rotate_left(7) ^ fnv1a(&text);
    for line in text.split(|b| *b == b'\n') {
        // LLD trims ASCII separators and recognizes only whole-line comments.
        // Hashes and Unicode whitespace within a rule are filename bytes.
        let space = |b: &u8| b.is_ascii_whitespace() || *b == 0x0b;
        let start = line.iter().position(|b| !space(b)).unwrap_or(line.len());
        let end = line
            .iter()
            .rposition(|b| !space(b))
            .map_or(start, |i| i + 1);
        let line = &line[start..end];
        if !line.is_empty() && !line.starts_with(b"#") {
            rules.push(parse_remap_bytes(line)?);
        }
    }
    Ok(())
}

pub struct LinkerScriptState<'a, 'arg> {
    pub lld: bool,
    pub sections: &'a mut Option<bald_script_sections::Sections>,
    /// The INSERT scripts `sections` came from, which another joins.
    pub insert_text: &'a mut bald_args_state::InsertScripts,
    pub entry: &'a mut Option<String>,
    pub lib_dirs: &'a mut Vec<PathBuf>,
    /// The scripts' `SEARCH_DIR`s, which GNU ld searches for DT_NEEDED
    /// entries too, and whether a script took the default script's place
    /// (and its directories with it): any but one that INSERTs.
    pub search_dirs: &'a mut (Vec<PathBuf>, bool),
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
    /// Warnings the scripts raised, reported once the command line is read.
    pub warnings: &'a mut Vec<String>,
}

/// Positional input flags in effect where the script appeared.
#[derive(Clone, Copy)]
pub struct ScriptInputMode {
    pub as_needed: bool,
    /// `--copy-dt-needed-entries` in force where the script appeared.
    pub copy_needed: bool,
    pub whole_archive: bool,
    pub link_static: bool,
    /// The `--start-group` the script was read in, or zero.
    pub group: u32,
    /// Between --start-lib and --end-lib: the script's objects stay lazy,
    /// as in lld.
    pub lazy: bool,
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
            script_applied: true,
            as_needed: mode.as_needed,
            copy_needed: mode.copy_needed,
            weak: false,
            whole_archive: mode.whole_archive,
            link_static: mode.link_static,
            binary: false,
            lazy: mode.lazy,
            group: mode.group,
        }),
        ScriptInputs::Entries(entries) => {
            push_script_inputs(entries, path, state.inputs, state.root, mode)
        }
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
    let found = find_command_file(root, path, state.lib_dirs, state.aux_hash);
    let path = found.as_str();
    state.aux_files.push(path.into());
    let bytes = std::fs::read(chroot(root, path))
        .with_context(|| format!("cannot read linker script {path}"))?;
    *state.aux_hash = state.aux_hash.rotate_left(9) ^ fnv1a(&bytes);
    let text = bald_script_text::decode(bytes)
        .with_context(|| format!("cannot decode linker script {path}"))?;
    // `INCLUDE "file"` resolves against the including script's directory,
    // then the -L search path, as GNU ld resolves it. Included content is
    // folded into the aux hash too, so editing one re-links.
    let dir = Path::new(path)
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    let dirs = state.lib_dirs.clone();
    // Read again with a later script, an earlier script's INCLUDEs take the
    // text found next to it: `replay` serves those, in the order read.
    let replay = std::cell::RefCell::new(Vec::<String>::new().into_iter());
    let texts = std::cell::RefCell::new(Vec::<String>::new());
    let included_files = std::cell::RefCell::new(Vec::<PathBuf>::new());
    let include_hash = std::cell::Cell::new(*state.aux_hash);
    let load = |name: &str| -> bald_error::Result<String> {
        if let Some(text) = replay.borrow_mut().next() {
            return Ok(text);
        }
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
        let bytes = std::fs::read(chroot(root, &found))
            .with_context(|| format!("cannot read INCLUDEd script {}", found.display()))
            .with_kind(ErrorKind::Environment)?;
        include_hash.set(include_hash.get().rotate_left(9) ^ fnv1a(&bytes));
        let text = bald_script_text::decode(bytes).with_kind(ErrorKind::Environment)?;
        texts.borrow_mut().push(text.clone());
        Ok(text)
    };
    let mut script =
        bald_script::parse_linking_for(&text, Some(&load), state.linker_version, state.lld)
            .with_context(|| format!("failed to parse linker script {path}"))?;
    let mut includes = texts.take();
    (state.warnings).extend(script.warnings.drain(..).map(|w| format!("{path}: {w}")));
    state.aux_files.extend(included_files.take());
    *state.aux_hash = include_hash.get();
    let inserting = |sections: &bald_script_sections::Sections| {
        sections
            .insert()
            .is_some_and(|insert| !insert.section.is_empty())
    };
    let mut text = text;
    let full = script.sections.as_ref().is_some_and(|new| !inserting(new));
    state.search_dirs.1 |= !script.sections.as_ref().is_some_and(inserting);
    if !state.insert_text.text.is_empty()
        && state
            .sections
            .as_ref()
            .is_some_and(|old| inserting(old) || full)
        && script.sections.is_some()
    {
        // GNU ld applies each script's INSERTs in turn: the scripts read
        // as one, each INSERT moving the commands since the last, into
        // the built-in layout or into the SECTIONS of a script after them.
        let earlier = std::mem::take(state.insert_text);
        text = format!("{}\n{text}", earlier.text);
        includes = [earlier.includes, includes].concat();
        *replay.borrow_mut() = includes.clone().into_iter();
        let joined =
            bald_script::parse_linking_for(&text, Some(&load), state.linker_version, state.lld)
                .with_context(|| format!("failed to parse linker script {path}"))?;
        script.sections = joined.sections;
        if full && let Some(sections) = script.sections.as_mut() {
            splice_inserts(sections).with_context(|| format!("linker script {path}"))?;
        }
        *state.sections = None;
    }
    let has_sections = script.sections.is_some();
    if let Some(new) = script.sections {
        if state.sections.is_some() {
            bail!("{path}: a second linker script with a SECTIONS command");
        }
        *state.insert_text = bald_args_state::InsertScripts { text, includes };
        *state.sections = Some(new);
    }
    if let Some(e) = script.entry {
        state.entry.get_or_insert(e);
    }
    for dir in script.search_dirs {
        state.lib_dirs.push(PathBuf::from(&dir));
        state.search_dirs.0.push(PathBuf::from(dir));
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
        bald_version_script::VersionScript::check_syntax(&text)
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

/// Move each INSERT's commands into the SECTIONS of the script after
/// them, which `sections` holds from the last INSERT on, as GNU ld does.
fn splice_inserts(sections: &mut Sections) -> Result<()> {
    let inserts = std::mem::take(&mut sections.inserts);
    let mut moved = std::mem::take(&mut sections.commands);
    let mut base = moved.split_off(inserts.last().map_or(0, |insert| insert.end));
    let mut moved = moved.into_iter();
    let mut start = 0;
    for insert in &inserts {
        let group: Vec<Command> = moved.by_ref().take(insert.end - start).collect();
        start = insert.end;
        let at = insert_position(&base, insert)?;
        base.splice(at..at, group);
    }
    sections.replace_commands(base);
    Ok(())
}

/// Where GNU ld puts an INSERT's commands: after the named description, or
/// after the one before it for BEFORE; past the symbol assignments there,
/// but ahead of a `.` assignment, which positions what follows it.
fn insert_position(commands: &[Command], insert: &bald_script_decls::Insert) -> Result<usize> {
    let output = |command: &Command| matches!(command, Command::Output(_) | Command::Discard(_));
    let named =
        |command: &Command| matches!(command, Command::Output(os) if os.name == insert.section);
    let Some(found) = commands.iter().position(named) else {
        bail!("{} not found for insert", insert.section);
    };
    let (from, mut ignore_dot) = match insert.after {
        true => (found + 1, false),
        false => match commands[..found].iter().rposition(output) {
            Some(before) => (before + 1, false),
            // Before the first description: past the `.` assignment that
            // starts the script, which GNU ld's walk passes over.
            None => (0, true),
        },
    };
    let mut dot = None;
    for (at, command) in commands.iter().enumerate().skip(from) {
        match command {
            Command::Assign(assign) if dot.is_none() && assign.is_dot() => {
                if !ignore_dot {
                    dot = Some(at);
                }
                ignore_dot = false;
            }
            Command::Assign(_) | Command::Assert(..) => {}
            Command::Output(_) | Command::Discard(_) => return Ok(dot.unwrap_or(at)),
        }
    }
    Ok(commands.len())
}

/// Turn a script's INPUT/GROUP entries into inputs. A `-lfoo` entry searches
/// like any other -l; a relative name resolves against the script's own
/// directory first, as GNU ld resolves it.
fn push_script_inputs<'arg>(
    entries: Vec<bald_script_types::ScriptInput>,
    script_path: &str,
    inputs: &mut Vec<Input<'arg>>,
    root: Option<&Path>,
    mode: ScriptInputMode,
) {
    let dir = Path::new(script_path).parent().unwrap_or(Path::new("."));
    let groups = entries.iter().map(|e| e.group).max().unwrap_or(0);
    let base = if groups != 0 && mode.group == 0 {
        bald_args_common::fresh_groups(groups)
    } else {
        0
    };
    for e in entries {
        let group = bald_args_common::script_entry_group(mode.group, base, e.group);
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
            script_applied: false,
            as_needed: mode.as_needed || e.as_needed,
            copy_needed: mode.copy_needed,
            weak: false,
            whole_archive: mode.whole_archive,
            link_static: mode.link_static,
            binary: e.binary,
            lazy: mode.lazy,
            group,
        });
    }
}

/// Read a version script and add it to the link's version text. Several of
/// them accumulate — `--version-script` twice, or once beside a `VERSION`
/// command in a linker script — because the grammar is a list of version
/// nodes and ld merges them the same way.
pub fn load_version_script(
    aux_files: &mut Vec<PathBuf>,
    (root, lib_dirs): (Option<&Path>, &[PathBuf]),
    path: &str,
    text_out: &mut Vec<String>,
    aux_hash: &mut u64,
) -> Result<()> {
    let found = find_command_file(root, path, lib_dirs, aux_hash);
    let path = found.as_str();
    aux_files.push(path.into());
    let bytes = std::fs::read(chroot(root, path))
        .with_context(|| format!("cannot read version script {path}"))?;
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(&bytes);
    let text = bald_script_text::decode(bytes)
        .with_context(|| format!("cannot decode version script {path}"))?;
    // The original file bytes were hashed before comment decoding.
    // Parsed here only to report a syntax error against the file it came
    // from; the accumulated text is parsed and validated as one script
    // later, so a node may inherit from another file's, as in ld and lld.
    bald_version_script::VersionScript::check_syntax(&text).with_context(|| path.to_string())?;
    text_out.push(text);
    Ok(())
}

pub fn load_dynamic_list(
    aux_files: &mut Vec<PathBuf>,
    (root, lib_dirs): (Option<&Path>, &[PathBuf]),
    path: &str,
    list: &mut Option<bald_version_script::DynamicList>,
    aux_hash: &mut u64,
    lld: bool,
) -> Result<()> {
    let found = find_command_file(root, path, lib_dirs, aux_hash);
    let path = found.as_str();
    aux_files.push(path.into());
    let bytes = std::fs::read(chroot(root, path))
        .with_context(|| format!("cannot read dynamic list {path}"))?;
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(&bytes);
    let text = bald_script_text::decode(bytes)
        .with_context(|| format!("cannot decode dynamic list {path}"))?;
    // The original file bytes were hashed before comment decoding.
    list.get_or_insert_with(Default::default)
        .add_file_for(&text, lld)
        .with_context(|| path.to_string())?;
    Ok(())
}

/// Preserve sequential assignments when one name has multiple --defsym values.
/// Ordinary unique definitions keep the direct numeric and alias routes.
pub fn ordered_defsym_assignments(
    sections: &mut Option<Sections>,
    state: &mut bald_args_state::ElfDynamicState,
    relocatable: bool,
    lld: bool,
) -> Result<bool> {
    use bald_args_state::DefsymKind;
    // A `-T` script's own assignment decides some names first.
    bald_args_defsym_order::order_against_script(sections, state, relocatable, lld)?;
    if state.defsym_order.len() <= 1 {
        state.defsym_order.clear();
        return Ok(false);
    }
    let mut seen = rustc_hash::FxHashSet::default();
    seen.reserve(state.defsym_order.len());
    let repeated = state.defsym_order.iter().any(|&(kind, index)| {
        let name = match kind {
            DefsymKind::Absolute => &state.defsyms[index].0,
            DefsymKind::Alias => &state.defsym_aliases[index].0,
            DefsymKind::Expression => &state.defsym_exprs[index].0,
        };
        !seen.insert(name.as_str())
    });
    if !repeated {
        state.defsym_order.clear();
        return Ok(false);
    }
    let mut assigns = Vec::with_capacity(state.defsym_order.len());
    for &(kind, index) in &state.defsym_order {
        let (name, expr) = match kind {
            DefsymKind::Absolute => {
                let (name, value) = &state.defsyms[index];
                (name, Expr::Num(*value))
            }
            DefsymKind::Alias => {
                let (name, target) = &state.defsym_aliases[index];
                (name, Expr::Sym(target.clone()))
            }
            DefsymKind::Expression => {
                let (name, text) = &state.defsym_exprs[index];
                let expr = bald_script::parse_expression_for(text, lld)
                    .with_context(|| format!("--defsym {name}={text}"))?;
                if relocatable && !matches!(expr, Expr::Num(_)) {
                    bail!(
                        "--defsym {name}={text}: a -r link takes only an integer or a symbol name"
                    );
                }
                if expr.reads_dot() {
                    bail!(
                        "--defsym {name}={text}: the location counter has no value outside SECTIONS"
                    );
                }
                (name, expr)
            }
        };
        assigns.push(Assign {
            id: AssignId::from_u32(0),
            name: name.clone(),
            expr,
            provide: false,
            hidden: false,
        });
    }
    if relocatable && sections.is_none() {
        *sections = Some(Sections::from_parsed(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![],
            vec![],
            vec![],
        ));
    }
    let synthetic = append_assignments(sections, assigns);
    state.defsyms.clear();
    state.defsym_aliases.clear();
    state.defsym_exprs.clear();
    state.defsym_order.clear();
    Ok(synthetic)
}

/// The `--defsym name=expr` values that are neither an integer nor a name.
/// GNU ld reads each as the script assignment `name = expr;` outside
/// SECTIONS, so they join the `-T` script's assignments, or, without one,
/// make a script of their own that adds to the linker's own layout the way
/// an INSERT script does. A constant folds to an absolute value instead, and
/// an alias of a name a script assigns becomes an assignment too: the name
/// has no value until the script's are known. Returns whether the script is
/// nothing but these assignments.
pub fn add_defsym_assignments(
    sections: &mut Option<bald_script_sections::Sections>,
    exprs: &[(String, String)],
    defsyms: &mut Vec<(String, u64)>,
    aliases: &mut Vec<(String, String)>,
    relocatable: bool,
    lld: bool,
) -> Result<bool> {
    let mut assigns = Vec::new();
    for (name, text) in exprs {
        let expr = bald_script::parse_expression_for(text, lld)
            .with_context(|| format!("--defsym {name}={text}"))?;
        if let Expr::Num(value) = expr {
            defsyms.push((name.clone(), value));
        } else if relocatable {
            // Keep nonconstant expressions outside the supported -r defsym syntax.
            bail!("--defsym {name}={text}: a -r link takes only an integer or a symbol name");
        } else if expr.reads_dot() {
            bail!("--defsym {name}={text}: the location counter has no value outside SECTIONS");
        } else {
            assigns.push((name.clone(), expr));
        }
    }
    let mut assigned: Vec<String> = (sections.iter())
        .flat_map(|sections| sections.symbols())
        .map(|(name, _, _)| name.to_string())
        .chain(assigns.iter().map(|(name, _)| name.clone()))
        .collect();
    while let Some(at) = (aliases.iter()).position(|(_, target)| assigned.contains(target)) {
        let (name, target) = aliases.remove(at);
        assigned.push(name.clone());
        assigns.push((name, Expr::Sym(target)));
    }
    let assigns = (assigns.into_iter())
        .map(|(name, expr)| Assign {
            id: AssignId::from_u32(0),
            name,
            expr,
            provide: false,
            hidden: false,
        })
        .collect();
    Ok(append_assignments(sections, assigns))
}

/// The options once what linker scripts read as inputs asked of the link
/// is applied, if one asked anything: an ENTRY, an EXTERN, an assignment.
/// A plain GROUP script, libc.so's, asks nothing and costs no copy.
pub fn implicit_script_args<'arg>(
    args: &bald_args_elf::LinkArgs<'_, 'arg>,
    scripts: &mut Vec<bald_input_script::ImplicitScript>,
) -> Result<Option<(bald_args_common::CommonArgs<'arg>, bald_args_elf::ElfArgs)>> {
    scripts.retain(bald_input_script::ImplicitScript::has_directives);
    if scripts.is_empty() {
        return Ok(None);
    }
    let (mut common, mut elf) = (args.common.clone(), args.elf.clone());
    apply_implicit_scripts(&mut common, &mut elf, std::mem::take(scripts))?;
    Ok(Some((common, elf)))
}

/// Apply what linker scripts read as input files asked of the link, in
/// link order, as ld applies an implicit script when it loads it: ENTRY
/// (unless `-e` named the entry), EXTERN as `-u`, and the assignments as
/// top-level script assignments — `--defsym`'s, with PROVIDE and HIDDEN.
/// A `-r` link takes constants only, as numeric `--defsym`s.
pub fn apply_implicit_scripts(
    common: &mut bald_args_common::CommonArgs<'_>,
    elf: &mut bald_args_elf::ElfArgs,
    scripts: Vec<bald_input_script::ImplicitScript>,
) -> Result<()> {
    let mut assigns = Vec::new();
    let wrap = elf.dynamic.wrap.clone();
    for mut script in scripts {
        bald_args_implicit_directives::apply(common, elf, &mut script)?;
        bald_script_wrap::rename_implicit(&mut script, &wrap);
        if let Some(layout) = script.sections.take() {
            replace_layout(elf, common, &script.path, layout)?;
        }
        if let Some(entry) = script.entry
            && !common.entry_explicit
        {
            common.entry = entry;
            common.entry_from_script = true;
        }
        elf.dynamic.undefined.extend(script.externs);
        if !common.relocatable {
            assigns.extend(script.assignments);
            continue;
        }
        for assign in script.assignments {
            let path = &script.path;
            let folded = bald_script_fold::fold_constants_for(assign.expr, elf.linking.ld_lld)
                .map_err(bald_error::Error::into_anyhow)?;
            match folded {
                Expr::Num(value) if !assign.provide && !assign.hidden => {
                    elf.dynamic.defsyms.retain(|(name, _)| *name != assign.name);
                    elf.dynamic.defsyms.push((assign.name, value));
                }
                _ => bail!(
                    "{path}: `{}`: a -r link takes only constant assignments from \
                     an implicit linker script",
                    assign.name
                ),
            }
        }
    }
    let mut sections = elf
        .script
        .script_sections
        .take()
        .map(std::sync::Arc::unwrap_or_clone);
    if append_assignments(&mut sections, assigns) {
        elf.script.defsyms_only = true;
        let starts = &elf.layout.section_start;
        set_address_overrides(
            sections.as_mut().unwrap(),
            starts,
            common.image_base,
            &elf.layout.control,
        );
    }
    let aliases = bald_args_script_aliases::implicit_assignments(
        sections.as_ref(),
        &mut elf.dynamic.defsym_aliases,
    );
    append_assignments(&mut sections, aliases);
    if let Some(layout) = sections.as_mut() {
        layout.lld = elf.linking.ld_lld;
    }
    elf.script.script_sections = sections.map(std::sync::Arc::new);
    Ok(())
}

/// An input script's SECTIONS command. GNU ld warns that `-T` was likely
/// meant and appends it to its default script. Bald does too, as an INSERT
/// after the last allocated section, when the script only adds sections;
/// one that also sets addresses or describes the default script's sections
/// it applies as `-T` would, as lld applies any. Assignments `--defsym`
/// made into a script of their own move into it.
fn replace_layout(
    elf: &mut bald_args_elf::ElfArgs,
    common: &bald_args_common::CommonArgs<'_>,
    path: &str,
    mut layout: Sections,
) -> Result<()> {
    // A MEMORY command alone describes no output section: ld says nothing.
    if (layout.commands.iter()).any(|command| matches!(command, Command::Output(_))) {
        eprintln!("bald: warning: {path} contains output sections; did you forget -T?");
    }
    let previous = elf.script.script_sections.take();
    if let Some(previous) = previous {
        if !elf.script.defsyms_only {
            bail!("{path}: a second linker script with a SECTIONS command");
        }
        let assigns = (previous.commands.iter())
            .filter_map(|command| match command {
                Command::Assign(assign) => Some(assign.clone()),
                _ => None,
            })
            .collect();
        let mut wrapped = Some(layout);
        append_assignments(&mut wrapped, assigns);
        layout = wrapped.unwrap_or_else(|| unreachable!());
    }
    elf.script.defsyms_only = false;
    if layout.inserts.is_empty() && only_adds_sections(&layout) {
        layout.inserts.push(bald_script_decls::Insert {
            after: true,
            section: String::new(),
            end: layout.commands.len(),
        });
    }
    let (starts, control) = (&elf.layout.section_start, &elf.layout.control);
    set_address_overrides(&mut layout, starts, common.image_base, control);
    if elf.linking.orphan_handling == bald_args_elf::OrphanHandling::Discard {
        layout.set_discard_orphans();
    }
    layout.lld = elf.linking.ld_lld;
    if let order @ (bald_args_elf::SectionOrder::SortByName
    | bald_args_elf::SectionOrder::SortByAlignment) = &elf.layout.section_order
    {
        bald_script_sort_section::apply(
            &mut layout,
            *order == bald_args_elf::SectionOrder::SortByAlignment,
        );
    }
    elf.script.script_sections = Some(std::sync::Arc::new(layout));
    Ok(())
}

/// Whether a SECTIONS command only adds output sections to a default
/// layout: it moves no address and names no section of GNU ld's script.
fn only_adds_sections(layout: &Sections) -> bool {
    layout.regions().is_empty()
        && layout.phdrs().is_empty()
        && layout.commands.iter().all(|command| match command {
            Command::Assign(assign) => !assign.is_dot(),
            Command::Output(output) => {
                !bald_script_decls::default_script_section(output.name.as_bytes())
                    && output.addr.is_none()
                    && output.region.is_none()
                    && output.lma_region.is_none()
                    && output.at.is_none()
            }
            _ => true,
        })
}

/// Load the files the `-T` script's input descriptions name literally.
pub fn load_script_named_files(state: &mut bald_args_state::ParseState<'_>) {
    if state.common.lld {
        return;
    }
    let Some(sections) =
        (state.script.script_sections.as_mut()).filter(|_| !state.script.defsyms_only)
    else {
        return;
    };
    let position = state
        .input
        .named_file_position((state.script.script_position).unwrap_or(state.input.inputs.len()));
    let search = NamedFileSearch {
        lib_dirs: &state.input.lib_dirs,
        sysroot: state.elf_link.sysroot.as_deref(),
        root: state.common.chroot.as_deref(),
    };
    load_named_files_first(
        position,
        sections,
        &mut state.input.inputs,
        search,
        &mut state.common.aux_hash,
    );
}

/// ld loads the inputs in its statement walk's order: a `-T` script ahead
/// of some inputs (`position` of them) loads the files its specs name
/// before them. A named file the command line does not give at all is
/// loaded there too, found as ld finds it: as named, then in each library
/// directory (the spec then selects the file by the path found). Which
/// candidate the search found, if any, folds into `aux_hash`: creating or
/// removing a file earlier on that path changes the link, so the relink
/// cache must not reuse the old output. A name found nowhere is loaded as
/// named, so the link fails on it as ld's does.
fn load_named_files_first(
    position: NamedFilePosition,
    sections: &mut Sections,
    inputs: &mut Vec<Input<'_>>,
    search: NamedFileSearch<'_>,
    aux_hash: &mut u64,
) {
    let mut next = position.index;
    let mut found_elsewhere = Vec::new();
    for name in sections.named_files() {
        let found = inputs.iter().position(
            |input| matches!(&input.kind, InputKind::File(path) if path.as_ref() == name),
        );
        if let Some(found) = found {
            if found < next {
                continue;
            }
            if found != next {
                let input = inputs.remove(found);
                inputs.insert(next, input);
            }
        } else if found_elsewhere.iter().any(|(named, _)| named == name) {
            // Found by an earlier spec's search.
            continue;
        } else {
            let found = std::iter::once(PathBuf::from(name))
                .chain(search.lib_dirs.iter().map(|dir| {
                    bald_args_values::expand_sysroot_path(dir, search.sysroot).join(name)
                }))
                .find(|path| chroot(search.root, path).is_file());
            let resolution = found
                .as_deref()
                .map_or(0, |path| fnv1a(path.as_os_str().as_encoded_bytes()) | 1);
            *aux_hash = aux_hash.rotate_left(11) ^ fnv1a(name.as_bytes()) ^ resolution;
            let path = match found {
                Some(path) if path.as_os_str() != name => {
                    let path = path.to_string_lossy().into_owned();
                    found_elsewhere.push((name.to_owned(), path.clone()));
                    path
                }
                _ => name.to_owned(),
            };
            inputs.insert(
                next,
                Input {
                    kind: InputKind::File(path.into()),
                    direct: false,
                    script_applied: false,
                    as_needed: position.as_needed,
                    copy_needed: false,
                    whole_archive: position.whole_archive,
                    lazy: position.lazy,
                    binary: position.binary,
                    link_static: position.link_static,
                    weak: false,
                    group: 0,
                },
            );
        }
        next += 1;
    }
    for (name, path) in found_elsewhere {
        retarget_named_file(sections, &name, &path);
    }
}

/// Where a script-named file not on the command line is searched for.
#[derive(Clone, Copy)]
struct NamedFileSearch<'a> {
    lib_dirs: &'a [PathBuf],
    sysroot: Option<&'a Path>,
    root: Option<&'a Path>,
}

/// ld's spec names the input statement it created for `name`, whichever
/// path the search opened it by; bald's selectors match the opened path.
fn retarget_named_file(sections: &mut Sections, name: &str, path: &str) {
    let mut retarget = |spec: &mut bald_script_sections::InputSpec| {
        if spec.file.named_file() == Some(name) {
            spec.file.rename_named_file(path);
        }
    };
    for command in &mut sections.commands {
        match command {
            Command::Discard(specs) => specs.iter_mut().for_each(&mut retarget),
            Command::Output(output) => (output.body.iter_mut()).for_each(|item| {
                if let SecCommand::Input(spec) = item {
                    retarget(spec);
                }
            }),
            _ => {}
        }
    }
}

/// An INSERT script with no full script after it to declare its segments:
/// a `:name` there has no PHDRS command to name (the parser left this
/// check to the end of the command line).
pub fn check_insert_phdrs(sections: Option<&Sections>) -> Result<()> {
    let Some(sections) = sections.filter(|sections| sections.phdrs().is_empty()) else {
        return Ok(());
    };
    for command in &sections.commands {
        if let Command::Output(os) = command
            && let Some(name) = os.phdrs.iter().find(|name| *name != "NONE")
        {
            bail!(
                "{}: `:{name}` needs a PHDRS command declaring the segments",
                os.name
            );
        }
    }
    Ok(())
}

/// The whole command line's addresses, for the script it ended with.
pub fn apply_address_overrides(state: &mut bald_args_state::ParseState<'_>) {
    if let Some(sections) = state.script.script_sections.as_mut() {
        let starts = &state.elf_layout.section_start;
        let control = &state.elf_layout.control;
        sections.norelro = !state.elf_link.z.relro && !state.common.lld;
        set_address_overrides(sections, starts, state.common.image_base, control);
    }
}

/// `-Ttext=` and its kin place their section in a script's layout too, as
/// ld's address statements do, and name a segment `SEGMENT_START` reads;
/// `-Ttext-segment=` is that segment for "text-segment", and
/// `-Trodata-segment=`/`-Tldata-segment=` for theirs.
pub fn set_address_overrides(
    sections: &mut bald_script_sections::Sections,
    starts: &[(String, u64)],
    image_base: Option<u64>,
    control: &bald_layout_control::LayoutControl,
) {
    let named = [
        ("text-segment", image_base),
        ("rodata-segment", control.rodata_segment),
        ("ldata-segment", control.ldata_segment),
    ];
    let segments = (starts.iter())
        .filter(|(name, _)| matches!(name.as_str(), ".text" | ".data" | ".bss"))
        .map(|(name, address)| (name[1..].to_string(), *address))
        .chain((named.into_iter()).filter_map(|(name, address)| Some((name.to_string(), address?))))
        .collect();
    sections.set_overrides(bald_script_decls::AddressOverrides {
        sections: bald_args_script_aliases::section_overrides(sections, starts),
        segments,
    });
}

pub fn expand_sysroot_inputs(inputs: &mut [Input<'_>], sysroot: Option<&Path>) {
    for input in inputs {
        if let InputKind::File(path) = &mut input.kind
            && (path.starts_with('=')
                || path.starts_with("$SYSROOT")
                || path.starts_with("${SYSROOT}"))
        {
            let value = if sysroot.is_some() {
                bald_args_values::expand_sysroot_path(Path::new(path.as_ref()), sysroot)
            } else {
                std::path::PathBuf::from(
                    path.strip_prefix('=')
                        .or_else(|| path.strip_prefix("$SYSROOT"))
                        .or_else(|| path.strip_prefix("${SYSROOT}"))
                        .unwrap(),
                )
            };
            *path = value.to_string_lossy().into_owned().into();
        }
    }
}
