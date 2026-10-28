/// Invocation-owned configuration; downstream phases receive borrowed views.
pub struct LinkConfiguration<'view, 'arg> {
    pub common: &'view bald_args_common::CommonArgs<'arg>,
    pub elf: &'view mut bald_args_elf::ElfArgs,
}
impl<'arg> LinkConfiguration<'_, 'arg> {
    pub fn view(&self) -> bald_args_elf::LinkArgs<'_, 'arg> {
        bald_args_elf::LinkArgs {
            common: self.common,
            elf: self.elf,
        }
    }
}
use anyhow::{Context, Result, bail};
use bald_args_common::{Input, InputKind};
use bald_args_defsym_order::append_assignments;
use bald_args_values::fnv1a;
use bald_error::{ErrorKind, ResultExt as _};
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, Sections};
use std::path::{Path, PathBuf};
/// Resolve absolute files under `--chroot`, retaining logical names for records.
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
    bald_args_script_files::retain_symbols_version_script(names)
}
pub fn read_symbol_list(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
    aux_hash: &mut u64,
    gnu_tokens: bool,
) -> Result<Vec<Vec<u8>>> {
    bald_args_script_files::read_symbol_list(aux_files, root, path, aux_hash, gnu_tokens)
}
pub fn read_remap_file(
    aux_files: &mut Vec<PathBuf>,
    root: Option<&Path>,
    path: &str,
    rules: &mut Vec<(Vec<u8>, PathBuf)>,
    aux_hash: &mut u64,
) -> Result<()> {
    bald_args_script_files::read_remap_file(aux_files, root, path, rules, aux_hash)
}
pub struct LinkerScriptState<'a, 'arg> {
    pub pages: (Option<u64>, Option<u64>),
    pub default_max_page_size: u64,
    pub lld: bool,
    pub cli_script_order: &'a mut Option<Box<bald_input_script::CliScriptOrder>>,
    pub sections: &'a mut Option<bald_script_sections::Sections>,
    /// The INSERT scripts `sections` came from, which another joins.
    pub insert_text: &'a mut bald_args_state::InsertScripts,
    pub entry: &'a mut Option<bald_script_name::Name>,
    pub lib_dirs: &'a mut Vec<PathBuf>,
    /// The scripts' `SEARCH_DIR`s, which GNU ld searches for DT_NEEDED
    /// entries too, and whether a script took the default script's place
    /// (and its directories with it): any but one that INSERTs.
    pub search_dirs: &'a mut (Vec<PathBuf>, bool),
    pub aux_hash: &'a mut u64,
    pub aux_files: &'a mut Vec<PathBuf>,
    pub targets: &'a mut Vec<String>,
    pub format_events: &'a mut Vec<bald_script_types::OutputFormatEvent>,
    pub output_arch: &'a mut Option<String>,
    pub output: &'a mut Option<PathBuf>,
    pub startup: &'a mut Option<PathBuf>,
    pub externs: &'a mut Vec<bald_script_name::Name>,
    pub force_common: &'a mut bool,
    pub force_group_allocation: &'a mut bool,
    /// `--enable-linker-version` came before the script.
    pub linker_version: bool,
    pub inhibit_common: &'a mut bool,
    pub version_text: &'a mut Vec<Vec<u8>>,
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
        ScriptInputs::WholeScript(source) => state.inputs.push(Input {
            kind: InputKind::File(source.into()),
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
        ScriptInputs::Entries(entries, script) => {
            push_script_inputs(entries, &script, &mut state, mode)
        }
    }
    Ok(())
}
/// What a `-T` script asks of the input list.
enum ScriptInputs {
    None,
    WholeScript(String),
    /// Files from a script whose non-input directives were already applied.
    Entries(Vec<bald_script_types::ScriptInput>, String),
}
/// Read `-T`, applying its layout, entry and search-path directives.
fn load_linker_script(path: &str, state: &mut LinkerScriptState<'_, '_>) -> Result<ScriptInputs> {
    let root = state.root;
    let found = find_command_file(root, path, state.lib_dirs, state.aux_hash);
    let path = found.as_str();
    state.aux_files.push(path.into());
    let bytes = std::fs::read(chroot(root, path))
        .with_context(|| format!("cannot read linker script {path}"))?;
    *state.aux_hash = state.aux_hash.rotate_left(9) ^ fnv1a(&bytes);
    let text = bytes;
    let dirs = state.lib_dirs.clone();
    // Replay earlier INCLUDEs in source order when joining INSERT scripts.
    let replay = std::cell::RefCell::new(Vec::<Vec<u8>>::new().into_iter());
    let texts = std::cell::RefCell::new(Vec::<Vec<u8>>::new());
    let included_files = std::cell::RefCell::new(std::collections::BTreeMap::<
        std::ffi::OsString,
        std::sync::Arc<Path>,
    >::new());
    let include_hash = std::cell::Cell::new(*state.aux_hash);
    let load = |name: &Path| -> bald_error::Result<Vec<u8>> {
        if let Some(text) = replay.borrow_mut().next() {
            return Ok(text);
        }
        let direct = name.to_path_buf();
        let found = if chroot(root, &direct).exists() {
            direct
        } else {
            dirs.iter()
                .map(|d| d.join(name))
                .find(|p| chroot(root, p).exists())
                .unwrap_or_else(|| PathBuf::from(name))
        };
        included_files.borrow_mut().insert(
            name.as_os_str().to_owned(),
            std::sync::Arc::from(found.as_path()),
        );
        let bytes = std::fs::read(chroot(root, &found))
            .with_context(|| format!("cannot read INCLUDEd script {}", found.display()))
            .with_kind(ErrorKind::Environment)?;
        include_hash.set(include_hash.get().rotate_left(9) ^ fnv1a(&bytes));
        let text = bytes;
        texts.borrow_mut().push(text.clone());
        Ok(text)
    };
    let mut memory = bald_script_types::memory::Memory::capture(state.sections.as_ref());
    let mut parsed = bald_script_parse::parse_linking_bytes_with_memory(
        &text,
        Some(&load),
        state.linker_version,
        state.lld,
        state.pages,
        state.default_max_page_size,
        memory.as_ref(),
    );
    if parsed.is_err() && state.lld {
        let (prior, files) = bald_args_script_files::memory::before(
            state.inputs,
            root,
            memory.as_ref(),
            state.pages,
            Some(&load),
        );
        if prior.is_some() {
            memory = prior;
            for (file, bytes) in files {
                state.aux_files.push(file);
                include_hash.set(include_hash.get().rotate_left(9) ^ fnv1a(&bytes));
            }
            parsed = bald_script_parse::parse_linking_bytes_with_memory(
                &text,
                Some(&load),
                state.linker_version,
                true,
                state.pages,
                state.default_max_page_size,
                memory.as_ref(),
            );
        }
    }
    let replay_memory = memory.as_ref().map(|memory| {
        memory.without_declarations(
            state
                .cli_script_order
                .as_ref()
                .and_then(|order| order.memory.last().map(|(_, memory)| memory)),
        )
    });
    let mut script = parsed.with_context(|| format!("failed to parse linker script {path}"))?;
    if script.invalid_input_target {
        bail!("{path}: INPUT uses an unsupported TARGET");
    }
    if let Some(name) = script.invalid_target.as_ref() {
        bail!("{path}: unsupported script target `{name}`");
    }
    let mut includes = texts.take();
    (state.warnings).extend(script.warnings.drain(..).map(|w| format!("{path}: {w}")));
    state.aux_files.extend(
        included_files
            .borrow()
            .values()
            .map(|path| path.to_path_buf()),
    );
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
        text = [earlier.text, vec![b'\n'], text].concat();
        includes = [earlier.includes, includes].concat();
        *replay.borrow_mut() = includes.clone().into_iter();
        let joined = bald_script_parse::parse_linking_bytes_with_memory(
            &text,
            Some(&load),
            state.linker_version,
            state.lld,
            state.pages,
            state.default_max_page_size,
            replay_memory.as_ref(),
        )
        .with_context(|| format!("failed to parse linker script {path}"))?;
        script.sections = joined.sections;
        if full && let Some(sections) = script.sections.as_mut() {
            splice_inserts(sections).with_context(|| format!("linker script {path}"))?;
        }
        *state.sections = None;
    }
    let initial_output = script.take_initial_output(state.lld, !state.inputs.is_empty());
    for dir in script.search_dirs {
        state.lib_dirs.push(PathBuf::from(&dir));
        state.search_dirs.0.push(dir);
    }
    let has_sections = script.sections.is_some();
    if let Some(new) = script.sections {
        if state.sections.is_some() {
            bail!("{path}: a second linker script with a SECTIONS command");
        }
        *state.insert_text = bald_args_state::InsertScripts { text, includes };
        *state.sections = Some(new);
    }
    if state.lld {
        bald_input_script::record_explicit(
            state.cli_script_order,
            state.inputs.len(),
            state.sections.as_ref(),
            &script.input_command_ends,
            script.output.is_some(),
            replay_memory.as_ref(),
        );
    }
    if let Some(e) = script.entry {
        let keep = bald_script_clause_policy::Repeated::Entry.keep(state.lld);
        let _discarded = keep.offer(state.entry, e);
    }
    state.targets.extend(script.target_constraints);
    if script.output_arch.is_some() {
        *state.output_arch = script.output_arch;
    }
    if let Some(o) = initial_output {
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
        bald_version_script::VersionScript::check_syntax_bytes(&text)
            .with_context(|| format!("{path}: VERSION"))?;
        state.version_text.push(text);
    }
    if let Some(file) = script.startup {
        bald_args_startup::declare(state.startup, file)?;
    }
    if state.lld && script.output.is_some() {
        return Ok(ScriptInputs::WholeScript(path.to_string()));
    }
    let inputs = match (has_sections, script.inputs.is_empty()) {
        (_, true) => ScriptInputs::None,
        (false, false) => ScriptInputs::WholeScript(path.to_string()),
        (true, false) => {
            for input in &mut script.inputs {
                if let Some(name) = &input.include {
                    input.include = included_files.borrow().get(name.as_os_str()).cloned();
                }
            }
            ScriptInputs::Entries(script.inputs, path.to_owned())
        }
    };
    if !state.lld || !matches!(&inputs, ScriptInputs::WholeScript(_)) {
        for mut event in script.output_formats {
            event.before_input += state.inputs.len();
            state.format_events.push(event);
        }
    }
    Ok(inputs)
}
/// Move each INSERT's commands into the SECTIONS of the script after
/// them, which `sections` holds from the last INSERT on, as GNU ld does.
fn splice_inserts(sections: &mut Sections) -> Result<()> {
    let inserts = std::mem::take(&mut sections.inserts);
    let mut moved = sections.edit_commands(std::mem::take);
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
    if insert.section.is_empty() {
        return Ok(commands.len());
    }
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
fn push_script_inputs<'arg>(
    entries: Vec<bald_script_types::ScriptInput>,
    script_path: &str,
    state: &mut LinkerScriptState<'_, 'arg>,
    mode: ScriptInputMode,
) {
    let groups = entries.iter().map(|e| e.group).max().unwrap_or(0);
    let base = if groups != 0 && mode.group == 0 {
        bald_args_common::fresh_groups(groups)
    } else {
        0
    };
    for e in entries {
        let group = bald_args_common::script_entry_group(mode.group, base, e.group);
        let kind = match e.path.to_str().and_then(|path| path.strip_prefix("-l")) {
            Some(lib) => InputKind::Lib(lib.to_string()),
            None => {
                let registration = (!state.lld).then(|| e.path.clone());
                let path = bald_args_script_files::script_input_path(
                    state.root,
                    e.include.as_deref().unwrap_or(Path::new(script_path)),
                    e.path,
                    state.lib_dirs,
                    state.lld,
                );
                if let Some(registration) = registration {
                    InputKind::ScriptFile(Box::new(bald_args_common::ScriptFile {
                        path,
                        registration,
                        producer: false,
                        literal: false,
                    }))
                } else {
                    match path.into_os_string().into_string() {
                        Ok(path) => InputKind::File(path.into()),
                        Err(path) => InputKind::NativeFile(path.into()),
                    }
                }
            }
        };
        state.inputs.push(Input {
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
    text_out: &mut Vec<Vec<u8>>,
    aux_hash: &mut u64,
) -> Result<()> {
    let found = find_command_file(root, path, lib_dirs, aux_hash);
    let path = found.as_str();
    aux_files.push(path.into());
    let bytes = std::fs::read(chroot(root, path))
        .with_context(|| format!("cannot read version script {path}"))?;
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(&bytes);
    // Parsed here only to report a syntax error against the file it came
    // from; the accumulated text is parsed and validated as one script
    // later, so a node may inherit from another file's, as in ld and lld.
    bald_version_script::VersionScript::check_syntax_bytes(&bytes)
        .with_context(|| path.to_string())?;
    text_out.push(bytes);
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
    let found = if lld {
        path.to_owned()
    } else {
        find_command_file(root, path, lib_dirs, aux_hash)
    };
    let path = found.as_str();
    aux_files.push(path.into());
    let bytes = std::fs::read(chroot(root, path))
        .with_context(|| format!("cannot read dynamic list {path}"))?;
    *aux_hash = aux_hash.rotate_left(9) ^ fnv1a(&bytes);
    list.get_or_insert_with(Default::default)
        .add_bytes_for(&bytes, lld)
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
    bald_args_defsym_order::ordered::ordered_defsym_assignments(sections, state, relocatable, lld)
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
    let mut assigned: Vec<Vec<u8>> = (sections.iter())
        .flat_map(|sections| sections.symbols())
        .map(|(name, _, _)| name.to_vec())
        .chain(assigns.iter().map(|(name, _)| name.as_bytes().to_vec()))
        .collect();
    while let Some(at) = (aliases.iter())
        .position(|(_, target)| assigned.iter().any(|name| name == target.as_bytes()))
    {
        let (name, target) = aliases.remove(at);
        assigned.push(name.as_bytes().to_vec());
        assigns.push((name, Expr::Sym(target.into())));
    }
    let assigns = (assigns.into_iter())
        .map(|(name, expr)| Assign {
            id: AssignId::from_u32(0),
            name: name.into(),
            expr,
            overlay_boundary: false,
            provide: false,
            hidden: false,
        })
        .collect();
    Ok(append_assignments(sections, assigns))
}
/// The options once what linker scripts read as inputs asked of the link
/// is applied, if one asked anything: an ENTRY, an EXTERN, an assignment.
/// A plain GROUP script, libc.so's, asks nothing and costs no copy.
pub fn implicit_script_args<'view, 'arg>(
    args: &bald_args_elf::LinkArgs<'view, 'arg>,
    scripts: &mut Vec<bald_input_script::ImplicitScript>,
) -> Result<
    Option<(
        std::borrow::Cow<'view, bald_args_common::CommonArgs<'arg>>,
        bald_args_elf::ElfArgs,
    )>,
> {
    implicit_script_args_for(args.common, args.elf, scripts)
}
/// Bind invocation-owned layouts without copying immutable argument groups.
/// Other directives retain the complete owned replay and its validation.
pub fn implicit_script_args_mut<'view, 'arg>(
    common: &'view bald_args_common::CommonArgs<'arg>,
    elf: &mut bald_args_elf::ElfArgs,
    scripts: &mut Vec<bald_input_script::ImplicitScript>,
) -> Result<
    Option<(
        std::borrow::Cow<'view, bald_args_common::CommonArgs<'arg>>,
        bald_args_elf::ElfArgs,
    )>,
> {
    scripts.retain(bald_input_script::ImplicitScript::has_directives);
    if !scripts.is_empty()
        && matches!(
            bald_args_implicit_directives::replay(common, elf, scripts)?,
            bald_args_implicit_directives::Replay::Bindings
        )
    {
        bind_implicit_inputs(elf, scripts);
        return Ok(None);
    }
    implicit_script_args_for(common, elf, scripts)
}
fn bind_implicit_inputs(
    elf: &mut bald_args_elf::ElfArgs,
    scripts: &mut Vec<bald_input_script::ImplicitScript>,
) {
    if let Some(bindings) = std::mem::take(scripts)
        .into_iter()
        .filter_map(|script| script.bindings)
        .last()
        && let Some(sections) = &mut elf.script.script_sections
    {
        bald_input_script::registration::bind_sections(
            std::sync::Arc::make_mut(sections),
            &bindings,
        );
    }
}
fn implicit_script_args_for<'view, 'arg>(
    common: &'view bald_args_common::CommonArgs<'arg>,
    elf: &bald_args_elf::ElfArgs,
    scripts: &mut Vec<bald_input_script::ImplicitScript>,
) -> Result<
    Option<(
        std::borrow::Cow<'view, bald_args_common::CommonArgs<'arg>>,
        bald_args_elf::ElfArgs,
    )>,
> {
    scripts.retain(bald_input_script::ImplicitScript::has_directives);
    if scripts.is_empty()
        && !elf.script.cli_script_order.as_ref().is_some_and(|order| {
            order
                .events
                .iter()
                .any(|(_, event)| matches!(event, bald_input_script::CliScriptEvent::Frozen(_)))
        })
    {
        return Ok(None);
    }
    match bald_args_implicit_directives::replay(common, elf, scripts)? {
        bald_args_implicit_directives::Replay::None => {
            scripts.clear();
            return Ok(None);
        }
        bald_args_implicit_directives::Replay::Bindings => {
            let mut elf = elf.clone();
            bind_implicit_inputs(&mut elf, scripts);
            return Ok(Some((std::borrow::Cow::Borrowed(common), elf)));
        }
        bald_args_implicit_directives::Replay::Directives => {}
    }
    let (mut common, mut elf) = (common.clone(), elf.clone());
    bald_args_implicit_directives::prepare_formats(&mut elf, scripts);
    apply_implicit_scripts(&mut common, &mut elf, std::mem::take(scripts))?;
    Ok(Some((std::borrow::Cow::Owned(common), elf)))
}
/// Apply what linker scripts read as input files asked of the link, in
/// link order, as ld applies an implicit script when it loads it: ENTRY
/// (unless `-e` named the entry), EXTERN as `-u`, and the assignments as
/// top-level script assignments — `--defsym`'s, with PROVIDE and HIDDEN.
/// A `-r` link takes constants only, as numeric `--defsym`s.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn apply_implicit_scripts(
    common: &mut bald_args_common::CommonArgs<'_>,
    elf: &mut bald_args_elf::ElfArgs,
    scripts: Vec<bald_input_script::ImplicitScript>,
) -> Result<()> {
    let ordered = bald_args_defsym_order::implicit::prepare(elf, &scripts)?;
    let mut provides = (!elf.linking.ld_lld).then(bald_input_script::provide::Capture::default);
    let mut assigns = Vec::new();
    let mut literal_bindings = None;
    let wrap = elf.dynamic.wrap.clone();
    let mut format_selected = false;
    for mut script in scripts {
        if let Some(bindings) = script.bindings.take() {
            literal_bindings = Some(bindings);
        }
        bald_args_implicit_directives::apply(common, elf, &mut script, &mut format_selected)?;
        bald_script_wrap::rename_implicit(&mut script, &wrap);
        if let Some(layout) = script.sections.take() {
            if let Some(capture) = &mut provides {
                capture.layout(
                    elf.script.script_sections.as_deref(),
                    elf.script.defsyms_only,
                    &layout,
                    &script,
                );
            }
            replace_layout(elf, common, &script.path, layout)?;
        }
        if !common.relocatable
            && let Some(capture) = &mut provides
        {
            capture.pending(assigns.len(), &script);
        }
        // Implicit scripts load after every `-T`; LLD keeps the first entry.
        let keep = bald_script_clause_policy::Repeated::Entry.keep(elf.linking.ld_lld);
        if let Some(entry) = script.entry
            && !common.entry_explicit
            && (keep == bald_script_clause_policy::Keep::Last || !common.entry_from_script)
        {
            common.set_script_entry(entry.into_bytes());
        }
        elf.dynamic.undefined.extend(script.externs);
        if !common.relocatable {
            assigns.extend(script.assignments);
            continue;
        }
        for mut assign in script.assignments {
            let path = &script.path;
            let folded = bald_script_fold::fold_constants_for(
                std::mem::replace(&mut assign.expr, Expr::Num(0)),
                elf.linking.ld_lld,
            )
            .map_err(bald_error::Error::into_anyhow)?;
            match folded {
                Expr::Num(value) if !assign.provide && !assign.hidden => {
                    bald_args_defsym_order::implicit_constant(
                        assign,
                        value,
                        &mut elf.dynamic.defsyms,
                        &mut assigns,
                    );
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
    if let Some(capture) = &mut provides {
        capture.before_append(sections.as_ref());
    }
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
        layout.default_bounds_provided = elf.output_kind.is_shared();
        // Assignments-only positional scripts precede the built-in definitions.
        layout.default_precedes |= elf.script.defsyms_only && !layout.lld;
    }
    elf.script.script_sections = sections.map(std::sync::Arc::new);
    bald_args_defsym_order::implicit::finish(elf, ordered);
    if let (Some(bindings), Some(sections)) = (literal_bindings, &mut elf.script.script_sections) {
        bald_input_script::registration::bind_sections(
            std::sync::Arc::make_mut(sections),
            &bindings,
        );
    }
    if let Some(capture) = provides {
        capture.finish(
            elf.script.script_sections.as_deref(),
            &mut elf.script.cli_script_order,
        )?;
    }
    Ok(())
}
/// An input script's SECTIONS command. GNU ld warns that `-T` was likely
/// meant and appends it after its default script, retaining its tail cursor.
/// LLD applies the positional layout as `-T`. Assignments `--defsym` made
/// into a script of their own move into it.
fn replace_layout(
    elf: &mut bald_args_elf::ElfArgs,
    common: &bald_args_common::CommonArgs<'_>,
    path: &str,
    mut layout: Sections,
) -> Result<()> {
    // A MEMORY command alone describes no output section: ld says nothing.
    if (layout.commands().iter()).any(|command| matches!(command, Command::Output(_))) {
        eprintln!("bald: warning: {path} contains output sections; did you forget -T?");
    }
    let previous = elf.script.script_sections.take();
    let explicit = previous.is_some() && !elf.script.defsyms_only;
    if let Some(previous) = previous {
        let mut previous = std::sync::Arc::unwrap_or_clone(previous);
        if explicit {
            // A later LLD layout replaces an assignments-only script's built-in anchor.
            if elf.linking.ld_lld
                && previous.regions().is_empty()
                && previous.phdrs().is_empty()
                && previous
                    .commands()
                    .iter()
                    .all(|command| matches!(command, Command::Assign(assign) if !assign.is_dot()))
            {
                previous.inserts.retain(|insert| !insert.section.is_empty());
            }
            layout = bald_script_append::append(previous, layout);
        } else {
            let assigns = previous
                .commands()
                .iter()
                .filter_map(|command| match command {
                    Command::Assign(assign) => Some(assign.clone()),
                    Command::Output(_) | Command::Discard(_) | Command::Assert(..) => None,
                })
                .collect();
            let mut wrapped = Some(layout);
            append_assignments(&mut wrapped, assigns);
            layout = wrapped.unwrap_or_else(|| unreachable!());
        }
    }
    elf.script.defsyms_only = false;
    if !elf.linking.ld_lld && !explicit {
        layout.default_precedes = true;
        layout.common_before_default = elf.output_kind.is_relocatable();
    }
    if !elf.linking.ld_lld && layout.inserts.is_empty() && layout.default_precedes {
        layout.inserts.push(bald_script_decls::Insert {
            after: true,
            section: Default::default(),
            end: layout.commands().len(),
        });
    }
    let (starts, control) = (&elf.layout.section_start, &elf.layout.control);
    set_address_overrides(&mut layout, starts, common.image_base, control);
    if elf.linking.orphan_handling == bald_args_elf::OrphanHandling::Discard {
        layout.set_discard_orphans();
    }
    layout.lld = elf.linking.ld_lld;
    layout.default_bounds_provided = elf.output_kind.is_shared();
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

/// Load the files the `-T` script's input descriptions name literally.
pub fn load_script_named_files(state: &mut bald_args_state::ParseState<'_>) -> Result<()> {
    if state.common.lld {
        return Ok(());
    }
    state.script.literal_input_mode = Some(state.input.named_file_position(0));
    let Some(sections) =
        (state.script.script_sections.as_mut()).filter(|_| !state.script.defsyms_only)
    else {
        return Ok(());
    };
    let position = state
        .input
        .named_file_position((state.script.script_position).unwrap_or(state.input.inputs.len()));
    let search = bald_args_script_files::named::Search {
        lib_dirs: &state.input.lib_dirs,
        sysroot: state.elf_link.sysroot.as_deref(),
        root: state.common.chroot.as_deref(),
    };
    bald_args_script_files::named::load_first(
        position,
        sections,
        &mut state.input.inputs,
        search,
        &mut state.common.aux_hash,
    )
}

/// An INSERT script with no full script after it to declare its segments:
/// a `:name` there has no PHDRS command to name (the parser left this
/// check to the end of the command line).
pub fn check_insert_phdrs(sections: Option<&Sections>) -> Result<()> {
    let Some(sections) = sections.filter(|sections| sections.phdrs().is_empty()) else {
        return Ok(());
    };
    for command in sections.commands().iter() {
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
        sections.z =
            bald_script_relro_types::ZRelro::new(state.elf_link.z.relro, state.elf_link.z.now);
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
