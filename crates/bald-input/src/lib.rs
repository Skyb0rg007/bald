//! Input loading and borrowed parsing with mappings retained in [`bald_input_storage::LinkStorage`].
use anyhow::{Context, Result, bail};
use bald_args_common::{Input, InputKind};
use bald_error::{ErrorKind, ResultExt as _};
use bald_input_expansion_group::RawGroup;
use bald_input_expansion_group::opening::GroupEnds;
use bald_input_expansion_group::path::{FilePath, retain_file_path, searched_library};
use bald_input_expansion_group::registry::Registry;
use bald_input_expansion_units::kind::{Kind, detect_kind};
use bald_input_expansion_units::{binary_input, expand_object, lazy_object, lto_unit};
use bald_input_libsearch::{LibrarySearch, library_target, probe};
use bald_input_load::{InputContext, mmap_input, mmap_input_meta_mode};
use bald_input_scan::scan_member_retained;
use bald_input_script::ImplicitScript;
use bald_input_shared::expand_shared_object;
use bald_input_types::{ExpandedInputs, RawInput};
use rayon::prelude::*;
use std::borrow::Cow;
use std::path::{Path, PathBuf};
pub fn expand_inputs<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
    preceding: &mut [RawInput<'link>],
) -> bald_error::Result<Vec<RawInput<'link>>> {
    let base = bald_input_rank::rank_after(preceding);
    expand_inputs_mode(input_context, inputs, lib_dirs, static_mode, false, Some(base), &[])
        .map(|expanded| bald_input_dedup::without_preceding_dsos(expanded.units, preceding, input_context.lld()))
        .with_kind(ErrorKind::MalformedInput)
}
pub fn expand_inputs_with_stats<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> bald_error::Result<ExpandedInputs<'link>> {
    expand_inputs_mode(input_context, inputs, lib_dirs, static_mode, false, None, &[])
        .with_kind(ErrorKind::MalformedInput)
}
pub fn expand_inputs_known_lengths_with_stats<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> bald_error::Result<ExpandedInputs<'link>> {
    expand_inputs_mode(input_context, inputs, lib_dirs, static_mode, true, None, &[])
        .with_kind(ErrorKind::MalformedInput)
}
pub fn expand_inputs_with_format_events<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
    known_lengths: bool,
    events: &[bald_script_types::OutputFormatEvent],
) -> bald_error::Result<ExpandedInputs<'link>> {
    expand_inputs_mode(input_context, inputs, lib_dirs, static_mode, known_lengths, None, events)
        .with_kind(ErrorKind::MalformedInput)
}
#[derive(Clone, Copy)]
struct ExpansionPath<'link> {
    path: FilePath<'link>,
    dso_name: Option<&'link str>,
    as_needed: bool,
    copy_needed: bool,
    whole_archive: bool,
    binary: bool,
    lazy: bool,
    link_static: bool,
    rank: u32,
    grouped: bool,
    checks_entries: bool,
    script_applied: bool,
    remapped: bool,
}
struct ExpansionContext<'work, 'link> {
    active: Option<&'work bald_input_script_depth::Active>,
    deep_stack: bool,
    source_inputs: &'work [Input<'link>],
    format_fallback: &'work std::sync::OnceLock<String>,
    trailing: Option<(&'work Input<'link>, u32)>,
    deferred_floor: &'work std::sync::OnceLock<Option<u32>>,
    input: &'work InputContext<'link>,
    libraries: &'work LibrarySearch<'work>,
    static_mode: bool,
    prefer_known_len: bool,
    dependency_group: (usize, usize),
    remap_position: usize,
    after_default: bool,
    memory: Option<&'work bald_script_types::memory::Memory>,
}
fn expand_inputs_mode<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
    prefer_known_len: bool,
    after: Option<u32>,
    format_events: &[bald_script_types::OutputFormatEvent],
) -> Result<ExpandedInputs<'link>> {
    let collect_stats = after.is_none();
    let mut ranks = bald_input_rank::scan_ranks(inputs, after.unwrap_or(0));
    let libraries = LibrarySearch::new(lib_dirs).with_target(library_target(input_context, inputs));
    let deferred_floor = std::sync::OnceLock::new();
    let format_fallback = std::sync::OnceLock::new();
    let context = ExpansionContext {
        active: None,
        deep_stack: false,
        source_inputs: inputs,
        format_fallback: &format_fallback,
        trailing: inputs.last().zip(ranks.last()).map(|(input, &rank)| (input, rank)),
        deferred_floor: &deferred_floor,
        input: input_context,
        libraries: &libraries,
        static_mode,
        prefer_known_len,
        dependency_group: (input_context.begin_dependency_batch(), 0),
        remap_position: 0,
        after_default: false,
        memory: input_context.script_memory().and_then(|order| order.initial.as_ref()),
    };
    let resolve = |(input, rank), libraries: &LibrarySearch<'_>, position| {
        resolve_input(input_context, static_mode, (input, rank, position), libraries)
    };
    let _prefetch = (inputs.len() >= bald_input_prefetch::MIN_INPUTS).then(|| {
        bald_input_prefetch::start(
            inputs
                .iter()
                .filter_map(|input| match &input.kind {
                    InputKind::File(path) => Some(PathBuf::from(&**path)),
                    InputKind::NativeFile(_)
                    | InputKind::ScriptFile(_)
                    | InputKind::Lib(_)
                    | InputKind::Framework(_) => None,
                })
                .collect(),
        )
    });
    let expand_one = |index: usize| -> Result<RawGroup<'link>> {
        let input = (&inputs[index], &ranks[index]);
        if let InputKind::ScriptFile(file) = &input.0.kind
            && file.producer
        {
            return Ok(RawGroup::producer(file, input.0, *input.1));
        }
        let input = resolve(input, &libraries, index)?;
        let context = ExpansionContext {
            dependency_group: (context.dependency_group.0, index),
            remap_position: index,
            ..context
        };
        if input.binary {
            input_context.note_dependency_order(input.path.as_path(), context.dependency_group);
            return binary_input(input_context, input.path, input.rank, index);
        }
        expand_path(input, &context, 0, &mut { input.rank })
    };
    let mut groups: Vec<Result<RawGroup<'link>>> = if inputs.len() >= LARGEST_FIRST_INPUTS {
        largest_first(inputs, &expand_one)
    } else {
        (0..inputs.len()).into_par_iter().map(expand_one).collect()
    };
    let mut script_dirs = input_context.script_search_dirs();
    let mut memory = context.memory.cloned();
    let mut memory_cursor = 0;
    let mut target = None;
    let mut mode_events = input_context.script_format.modes().iter().peekable();
    for (index, group) in groups.iter_mut().enumerate() {
        if after.is_none() {
            while mode_events.peek().is_some_and(|event| event.0 <= index) {
                mode_events.next();
                target = None;
            }
            if let Some(binary) = target.filter(|&binary| binary != inputs[index].binary) {
                input_context.forget_search_dirs(index);
                *group = resolve((&inputs[index], &ranks[index]), &libraries, index).and_then(|mut input| {
                    input.binary = binary;
                    expand_path(
                        input,
                        &ExpansionContext {
                            remap_position: index,
                            dependency_group: (context.dependency_group.0, index),
                            ..context
                        },
                        0,
                        &mut { input.rank },
                    )
                });
                script_dirs = input_context.script_search_dirs();
            }
            if let Ok(group) = &group {
                target = group.input_target().or(target);
            }
        }
        if let Some(order) = input_context.script_memory() {
            order.advance(&mut memory_cursor, index, &mut memory).map_err(anyhow::Error::msg)?;
        }
        if (group.is_ok() && !matches!(group, Ok(RawGroup::Script(..))))
            || matches!(&inputs[index].kind, InputKind::ScriptFile(file) if file.producer)
        {
            continue;
        }
        let limit = script_dirs.partition_point(|&(position, _)| position < index);
        if memory.is_none()
            && (limit == 0
                || group.as_ref().is_ok_and(|g| g.search_dirs_redundant(libraries.dirs(), &script_dirs[..limit])))
        {
            if let Ok(group) = group {
                group.observe_memory(&mut memory);
            }
            continue;
        }
        let earlier = script_dirs[..limit].iter().map(|(_, dir)| dir.clone());
        let dirs: Vec<_> = libraries.dirs().iter().cloned().chain(earlier).collect();
        let search = LibrarySearch::new(&dirs).with_target(libraries.target());
        let searched = ExpansionContext {
            libraries: &search,
            memory: memory.as_ref(),
            dependency_group: (context.dependency_group.0, index),
            remap_position: index,
            ..context
        };
        input_context.forget_search_dirs(index);
        *group = resolve((&inputs[index], &ranks[index]), &search, index)
            .and_then(|input| expand_path(input, &searched, 0, &mut { input.rank }));
        if let Ok(group) = group {
            group.observe_memory(&mut memory);
        }
        script_dirs = input_context.script_search_dirs();
    }
    if let Some(order) = input_context.script_memory() {
        order.advance(&mut memory_cursor, inputs.len(), &mut memory).map_err(anyhow::Error::msg)?;
    }
    let mut literal_bindings = None;
    if let Some(mut registry) = Registry::new(&mut groups, inputs) {
        let (positions, script_dirs): (Vec<_>, Vec<_>) = input_context.script_search_dirs().into_iter().unzip();
        let base_dirs = libraries.dirs().len();
        let all_dirs: Vec<_> = libraries.dirs().iter().cloned().chain(script_dirs).collect();
        for (index, group) in groups.iter_mut().enumerate() {
            let Ok(group) = group else {
                continue;
            };
            group.complete(&mut registry, &mut |pending, rank, cursor| {
                let limit = if pending.explicit {
                    positions.partition_point(|&position| position <= index)
                } else {
                    positions.len()
                };
                let dirs = &all_dirs[..base_dirs + limit];
                let libraries = LibrarySearch::new(dirs).with_target(context.libraries.target());
                let searched = ExpansionContext {
                    libraries: &libraries,
                    dependency_group: (context.dependency_group.0, index),
                    remap_position: index,
                    ..context
                };
                let resolved = std::iter::once(pending.path.clone())
                    .chain(dirs.iter().map(|dir| dir.join(&pending.path)))
                    .find_map(|candidate| probe(input_context, candidate).ok())
                    .unwrap_or(pending.path);
                let mode = pending.mode;
                input_context.check_not_output(&pending.registration.to_string_lossy(), &resolved)?;
                expand_path(
                    ExpansionPath {
                        path: retain_file_path(input_context.storage(), resolved),
                        dso_name: None,
                        as_needed: mode.as_needed,
                        copy_needed: mode.copy_needed,
                        whole_archive: mode.whole_archive,
                        binary: mode.binary,
                        lazy: mode.lazy,
                        link_static: mode.link_static,
                        rank,
                        grouped: mode.grouped,
                        checks_entries: false,
                        script_applied: false,
                        remapped: false,
                    },
                    &searched,
                    mode.depth + 1,
                    cursor,
                )
            })?;
        }
        literal_bindings = Some(registry.finish(&mut groups));
    }
    let cap = groups.iter().map(|g| g.as_ref().map_or(0, RawGroup::len)).sum();
    let object_bytes = if collect_stats {
        groups.iter().fold(0u64, |bytes, group| bytes.saturating_add(group.as_ref().map_or(0, RawGroup::object_bytes)))
    } else {
        0
    };
    let mut out = Vec::with_capacity(cap);
    let mut group_ends = GroupEnds::new(inputs, &groups);
    let mut scripts = Vec::new();
    let storage = input_context.storage();
    let mut renumber = bald_input_rank::Renumber::default();
    let mut deferred = Vec::new();
    let mut formats = format_events.iter().cloned().peekable();
    for (index, g) in groups.into_iter().enumerate() {
        if !format_events.is_empty() {
            bald_input_script::push_format_events(&mut formats, index, true, &mut scripts);
        }
        let mut g = g?;
        let before = out.len();
        group_ends.before(inputs[index].group, before);
        if !input_context.lld()
            && !inputs[index].script_applied
            && matches!(&g, RawGroup::Script(_, _, scripts, _) if scripts.iter().any(|s| s.sections.is_some()))
        {
            g.defer_externs(before, &mut scripts);
            deferred.push((index, before, g));
            continue;
        }
        g.place(storage, &mut ranks[index], &mut renumber, &mut out, &mut scripts)?;
        group_ends.after(inputs[index].group, before, out.len());
    }
    for (index, opening, g) in deferred {
        let before = out.len();
        g.place(storage, &mut ranks[index], &mut renumber, &mut out, &mut scripts)?;
        // The script's layout replay stays deferred, but earlier explicit
        // commands at this argument boundary still precede the next archive.
        ranks[index] = u32::try_from(opening).context("too many expanded inputs")?;
        group_ends.after(inputs[index].group, before, out.len());
    }
    if !format_events.is_empty() {
        bald_input_script::push_format_events(&mut formats, inputs.len(), true, &mut scripts);
        anyhow::ensure!(formats.peek().is_none(), "script format event exceeds input list");
    }
    group_ends.assign(inputs, &mut scripts);
    input_context.record_trace_inputs(&out);
    let dedup_bytes = if literal_bindings.is_some() { 0 } else { object_bytes };
    let removed =
        bald_input_expansion_group::deduplicate(input_context.lld(), &mut out, dedup_bytes, &mut ranks, &mut scripts);
    if let Some(bindings) = literal_bindings {
        scripts.push(ImplicitScript { bindings: Some(bindings), ..Default::default() });
    }
    Ok(ExpandedInputs {
        input_positions: ranks,
        units: out,
        object_bytes: object_bytes.saturating_sub(removed),
        scripts,
    })
}
#[inline(always)]
fn resolve_input<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    static_mode: bool,
    (input, &rank, position): (&Input<'arg>, &u32, usize),
    libraries: &LibrarySearch<'_>,
) -> Result<ExpansionPath<'link>> {
    let (p, dso_name): (FilePath<'link>, Option<&'link str>) = match &input.kind {
        InputKind::File(Cow::Borrowed(p)) => (FilePath::Text(p), None),
        InputKind::NativeFile(path) => (FilePath::Native(input_context.storage().retain(path.clone())), None),
        InputKind::File(Cow::Owned(p)) => (FilePath::Text(input_context.storage().retain(p.clone()).as_str()), None),
        InputKind::Lib(name) => {
            let mapped = if input_context.lld() {
                Cow::Borrowed(Path::new(name.as_str()))
            } else {
                input_context.remap_path_at(Path::new(name.as_str()), position)
            };
            let name = mapped.to_string_lossy();
            if name == "NUL" && matches!(mapped, Cow::Owned(_)) {
                return Ok(ExpansionPath {
                    path: FilePath::Text(""),
                    dso_name: None,
                    as_needed: false,
                    copy_needed: false,
                    whole_archive: false,
                    binary: false,
                    lazy: false,
                    link_static: false,
                    rank,
                    grouped: false,
                    checks_entries: false,
                    script_applied: false,
                    remapped: true,
                });
            }
            let resolved =
                libraries.find(input_context, &name, input.link_static || (static_mode && input_context.lld()))?;
            searched_library(input_context.storage(), &name, resolved, input_context.lld())
        }
        InputKind::ScriptFile(file) => (retain_file_path(input_context.storage(), file.path.clone()), None),
        InputKind::Framework(name) => {
            bail!("-framework {name} is a Mach-O option, but this is an ELF link")
        }
    };
    Ok(ExpansionPath {
        path: p,
        dso_name,
        as_needed: input.as_needed,
        copy_needed: input.copy_needed,
        whole_archive: input.whole_archive,
        binary: input.binary,
        lazy: input.lazy,
        link_static: input.link_static,
        rank,
        grouped: input.group != 0,
        checks_entries: !input.direct,
        script_applied: input.script_applied,
        remapped: !input_context.lld() && matches!(input.kind, InputKind::Lib(_)),
    })
}
fn expand_input_script<'link>(
    input: ExpansionPath<'link>,
    data: &'link [u8],
    context: &ExpansionContext<'_, 'link>,
    depth: u32,
    cursor: &mut u32,
) -> Result<RawGroup<'link>> {
    let ExpansionPath { path, as_needed, whole_archive, link_static, mut rank, grouped, lazy, checks_entries, .. } =
        input;
    let parent = bald_script_text::script_parent(path.as_path());
    let input_parent = if !input.script_applied && !context.input.lld() && parent.as_os_str().is_empty() {
        Path::new(".")
    } else if input.script_applied && !context.input.lld() {
        Path::new("")
    } else {
        parent
    };
    let parsed_dirs = std::rc::Rc::new(std::cell::RefCell::new(Vec::<PathBuf>::new()));
    let included = std::cell::RefCell::new(std::collections::BTreeMap::new());
    let load = |name: &Path| -> bald_error::Result<Vec<u8>> {
        let found = std::iter::once(name.to_path_buf())
            .chain(context.libraries.all_dirs(context.input).map(|dir| dir.join(name)))
            .chain(parsed_dirs.borrow().iter().map(|dir| dir.join(name)))
            .find_map(|candidate| probe(context.input, candidate).ok())
            .unwrap_or_else(|| PathBuf::from(name));
        included.borrow_mut().insert(name.as_os_str().to_owned(), std::sync::Arc::<Path>::from(found.as_path()));
        let text = mmap_input(context.input, &found)
            .map(|data| data.to_vec())
            .with_context(|| format!("cannot read INCLUDEd script {}", found.display()))
            .with_kind(ErrorKind::Environment)?;
        Ok(text)
    };
    let Some(mut script) = bald_input_script::parse_with_memory_and_dirs(
        data,
        Some(&load),
        context.input.lld(),
        context.input.script_pages(),
        if input.script_applied { None } else { context.memory },
        context.input.script_search_dirs_enabled().then(|| parsed_dirs.clone()),
    )
    .with_context(|| format!("{}: invalid linker script", path.as_path().display()))?
    else {
        bail!("{}: unrecognized file type", path.as_path().display());
    };
    if !input.script_applied
        && (depth != 0 || checks_entries || input.dso_name.is_some())
        && !context.input.lld()
        && script
            .sections
            .as_ref()
            .is_some_and(|sections| sections.commands().iter().any(|command| command.output().is_some()))
    {
        bail!("{}: file format not recognized", path.as_path().display());
    }
    if !input.script_applied && (depth != 0 || checks_entries || input.dso_name.is_some()) {
        bald_input_libsearch::check_input_format(
            &script,
            context.input,
            context.source_inputs,
            context.format_fallback,
        )
        .with_context(|| format!("{}: incompatible input script", path.as_path().display()))?;
    }
    let literals = if !input.script_applied && !context.input.lld() {
        bald_input_script::registration::literals(&script)?
    } else {
        Vec::new()
    };
    let mut output = context.input.lld().then(|| script.output.take()).flatten();
    let output_after = script.output_after_inputs;
    let input_count = script.inputs.len();
    let formats = if context.input.lld() { std::mem::take(&mut script.output_formats) } else { Vec::new() };
    let mut formats = formats.into_iter().peekable();
    let mut next_directive = bald_input_script::next_directive(&mut formats, output.is_some(), output_after);
    let mut memory =
        bald_script_types::memory::Memory::capture(script.sections.as_ref()).or_else(|| context.memory.cloned());
    let (mut scripts, command_order) = bald_input_script::ordered_directives(
        path.name(context.input.storage()),
        &mut script,
        input.script_applied,
        context.input.lld(),
        context.dependency_group.1,
    )?;
    let after_default = bald_input_script::opening::inherit(&mut scripts, context.after_default, context.input.lld());
    let context = &ExpansionContext {
        after_default,
        remap_position: if !input.script_applied && !context.input.lld() { usize::MAX } else { context.remap_position },
        ..*context
    };
    let mut rank_bias = 0;
    if depth == 0
        && !input.script_applied
        && !context.input.lld()
        && command_order.is_none()
        && literals.is_empty()
        && !script.inputs.is_empty()
        && scripts.iter().any(|script| script.sections.is_some())
        && let Some(floor) = *context.deferred_floor.get_or_init(|| {
            bald_input_expansion_group::path::trailing_object_floor(
                context.input,
                context.trailing,
                context.source_inputs.len().saturating_sub(1),
            )
        })
        && rank.checked_add(2).is_some_and(|rank| rank < floor)
    {
        rank_bias = floor - rank;
        rank = floor;
        *cursor = floor;
    }
    let mut groups = bald_input_script::opening::Groups::default();
    let mut units = Vec::new();
    let mut object_bytes = 0u64;
    let mut nested_scripts = false;
    let (dirs, libraries, searched);
    if !context.input.lld() {
        context.input.note_search_dirs(rank, context.dependency_group.1, &script.search_dirs);
    }
    let context = match script.search_dirs.is_empty() || context.input.lld() {
        true => context,
        false => {
            dirs = (context.libraries.dirs().iter().cloned())
                .chain(script.search_dirs.iter().map(|dir| context.input.expand_search_dir(dir)))
                .collect::<Vec<_>>();
            libraries = LibrarySearch::new(&dirs).with_target(context.libraries.target());
            searched = ExpansionContext { libraries: &libraries, ..*context };
            &searched
        }
    };
    let mut registrations = (!context.input.lld()).then(|| bald_input_script::registration::Plan {
        rank_bias,
        explicit: input.script_applied,
        inputs: Vec::with_capacity(script.inputs.len()),
        literals,
        opened: None,
        at: 0,
        mode: bald_input_script::registration::Mode::final_flags(
            context.input.literal_input_mode().unwrap_or(bald_args_common::NamedFilePosition {
                index: 0,
                as_needed: false,
                whole_archive: false,
                lazy: false,
                binary: false,
                link_static: false,
            }),
            rank,
            depth,
        ),
    });
    if registrations.is_some() && scripts.is_empty() {
        scripts.push(ImplicitScript::default());
    }
    let base_context = context;
    let mut local_search = None;
    let mut search_effects = Vec::new();
    let mut search_count = 0;
    let append_dirs = |search: &mut Option<LibrarySearch<'static>>, effects: &mut Vec<PathBuf>, dirs: &[PathBuf]| {
        if dirs.is_empty() {
            return;
        }
        let search = search.get_or_insert_with(|| {
            LibrarySearch::owned(base_context.libraries.dirs().to_vec()).with_target(base_context.libraries.target())
        });
        for dir in dirs {
            search.push_dir(base_context.input.expand_search_dir(dir));
            effects.push(dir.clone());
        }
    };
    let mut last = 0;
    for (index, mut entry) in script.inputs.into_iter().enumerate() {
        if base_context.input.lld() {
            let count = entry.search_dirs;
            append_dirs(&mut local_search, &mut search_effects, &script.search_dirs[search_count..count]);
            search_count = count;
        }
        let searched;
        let context = if let Some(search) = local_search.as_ref() {
            searched = ExpansionContext { libraries: search, ..*base_context };
            &searched
        } else {
            base_context
        };
        if !context.input.lld()
            && (entry.quoted || !entry.path.as_os_str().as_encoded_bytes().starts_with(b"-l"))
            && let Cow::Owned(mapped) = context.input.remap_path_at(&entry.path, context.remap_position)
        {
            if mapped == Path::new("NUL") {
                continue;
            }
            entry.path = mapped;
        }
        groups.enter(entry.group, units.len(), &mut scripts);
        if index == next_directive {
            if index == output_after {
                bald_input_script::push_output_directive(&mut scripts, &mut output);
            }
            bald_input_script::push_format_events(&mut formats, index, input.script_applied, &mut scripts);
            next_directive = bald_input_script::next_directive(&mut formats, output.is_some(), output_after);
        }
        let previous = std::mem::replace(&mut last, entry.group);
        if !grouped && (entry.group == 0 || entry.group != previous) {
            *cursor = cursor.checked_add(2).context("too many inputs to order")?;
        }
        let at = if grouped { rank } else { *cursor };
        let storage = context.input.storage();
        let (resolved, dso_name) = if let Some(lib) = (context.input.lld() || !entry.quoted)
            .then(|| entry.path.as_os_str().as_encoded_bytes().strip_prefix(b"-l"))
            .flatten()
        {
            #[cfg(unix)]
            let lib = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(lib);
            #[cfg(not(unix))]
            let lib = std::ffi::OsStr::new(std::str::from_utf8(lib).ok().context("a library's name is not Unicode")?);
            let mapped = if context.input.lld() {
                Cow::Borrowed(Path::new(lib))
            } else {
                context.input.remap_path_at(Path::new(lib), context.remap_position)
            };
            if matches!(mapped, Cow::Owned(_)) && mapped == Path::new("NUL") {
                continue;
            }
            let lib = mapped.as_os_str();
            let found = (context.libraries).find_native(
                context.input,
                lib,
                link_static || (context.static_mode && context.input.lld()),
            )?;
            let (path, identity) = searched_library(storage, &lib.to_string_lossy(), found, context.input.lld());
            (path, identity)
        } else {
            let direct = context.input.script_input_path(path.as_path(), &entry.path);
            let mut searched = false;
            let resolved = if direct.is_absolute() {
                probe(context.input, direct).unwrap_or_else(|path| path)
            } else {
                let included = entry
                    .include
                    .as_ref()
                    .filter(|_| context.input.lld())
                    .and_then(|name| included.borrow().get(name.as_os_str()).cloned());
                let parent = if let Some(included) = &included {
                    bald_script_text::script_parent(included)
                } else {
                    input_parent
                };
                let local = if parent.as_os_str() == "." {
                    let mut local = PathBuf::with_capacity(entry.path.as_os_str().len() + 2);
                    local.push(parent);
                    local.push(&entry.path);
                    local
                } else {
                    parent.join(&entry.path)
                };
                probe(context.input, local).or_else(|_| probe(context.input, direct.clone())).unwrap_or_else(|_| {
                    searched = true;
                    context
                        .libraries
                        .all_dirs(context.input)
                        .map(|dir| dir.join(&entry.path))
                        .find_map(|candidate| probe(context.input, candidate).ok())
                        .unwrap_or(direct)
                })
            };
            if checks_entries {
                context.input.check_not_output(&entry.path.to_string_lossy(), &resolved)?;
            }
            if searched && context.input.lld() {
                searched_library(storage, "", resolved, true)
            } else {
                (retain_file_path(storage, resolved), None)
            }
        };
        let nested = ExpansionContext { memory: memory.as_ref(), ..*context };
        let group = expand_path(
            ExpansionPath {
                path: resolved,
                dso_name,
                as_needed: as_needed || entry.as_needed,
                copy_needed: input.copy_needed,
                whole_archive,
                binary: entry.binary,
                lazy,
                link_static,
                rank: at,
                grouped: grouped || entry.group != 0,
                checks_entries: false,
                script_applied: false,
                remapped: !context.input.lld(),
            },
            &nested,
            depth + 1,
            cursor,
        )?;
        nested_scripts |= matches!(group, RawGroup::Script(..));
        if base_context.input.lld()
            && let RawGroup::Script(_, _, child_scripts, _) = &group
            && let Some(dirs) = child_scripts.first().and_then(|script| script.replay_search_dirs.as_deref())
        {
            append_dirs(&mut local_search, &mut search_effects, dirs);
        }
        group.observe_memory(&mut memory);
        if let Some(plan) = &mut registrations {
            plan.inputs.push(bald_input_script::registration::Entry {
                path: entry.path,
                units: units.len()..units.len() + if matches!(group, RawGroup::Script(..)) { 0 } else { group.len() },
            });
        }
        object_bytes = object_bytes.saturating_add(group.object_bytes());
        group.push_into(&mut units, &mut scripts);
        if command_order.is_some() {
            bald_input_script::CommandOrder::push_after(&command_order, index, &mut scripts);
            bald_input_script::CommandOrder::load_after(&command_order, index, units.len(), &mut scripts);
        }
    }
    if let Some(mut plan) = registrations {
        plan.at = units.len();
        scripts[0].registration = Some(Box::new(plan));
    }
    groups.finish(units.len(), &mut scripts);
    bald_input_script::push_output_directive(&mut scripts, &mut output);
    bald_input_script::push_format_events(&mut formats, input_count, input.script_applied, &mut scripts);
    if context.input.lld() {
        search_effects.extend(script.search_dirs[search_count..].iter().cloned());
        if depth == 0 {
            context.input.note_search_dirs(rank, context.dependency_group.1, &search_effects);
        }
    }
    if context.input.lld() && depth != 0 && !search_effects.is_empty() && scripts.is_empty() {
        scripts.push(ImplicitScript::default());
    }
    if (context.input.lld() && depth != 0
        || depth == 0 && !input.script_applied && !nested_scripts && included.borrow().is_empty())
        && let Some(first) = scripts.first_mut()
    {
        first.replay_search_dirs = Some(if context.input.lld() { search_effects } else { script.search_dirs });
    }
    Ok(RawGroup::Script(units, object_bytes, scripts, *cursor))
}
fn expand_path<'link>(
    input: ExpansionPath<'link>,
    context: &ExpansionContext<'_, 'link>,
    depth: u32,
    cursor: &mut u32,
) -> Result<RawGroup<'link>> {
    if depth == 8 && !context.deep_stack {
        let context = ExpansionContext { deep_stack: true, ..*context };
        return bald_stack_work::run(64 * 1024 * 1024, || expand_path(input, &context, depth, cursor))
            .context("cannot allocate implicit-script expansion stack")?;
    }
    context.input.note_dependency_order(input.path.as_path(), context.dependency_group);
    let ExpansionPath {
        path, dso_name, as_needed, copy_needed, whole_archive, grouped, link_static, lazy, rank, ..
    } = input;
    if depth > 8192 {
        bail!("{}: linker scripts nested too deeply", path.as_path().display());
    }
    let gnu_remap = !context.input.lld() && !input.remapped;
    let Some(mapped) = bald_input_expansion_group::path::opening_path(
        context.input,
        path.as_path(),
        input.remapped,
        context.remap_position,
    ) else {
        return Ok(RawGroup::Many(Vec::new(), 0));
    };
    if input.binary {
        return binary_input(context.input, path, rank, context.remap_position);
    }
    let named = depth == 0 && dso_name.is_none();
    if gnu_remap {
        bald_input_expansion_group::path::note_remap(context.input, path.as_path(), &mapped);
    }
    let load = if input.remapped || gnu_remap { bald_input_load::mmap_resolved_input } else { mmap_input_meta_mode };
    let (data, time) = load(context.input, &mapped, context.prefer_known_len, named, context.remap_position)?;
    let file_path = path;
    let path = path.name(context.input.storage());
    if file_path.native() {
        context.input.storage().note_native_name(path, file_path.as_path().as_os_str().as_encoded_bytes().to_vec(), 0);
    }
    let kind = detect_kind(data);
    match kind {
        Kind::Object | Kind::Bitcode if lazy => lazy_object(context.input.storage(), path, data, rank),
        Kind::Object => expand_object(context.input, path, data, time, rank, !file_path.native()),
        Kind::Archive | Kind::ThinArchive => bald_input_expansion_units::archive::expand(
            context.input,
            path,
            data,
            matches!(kind, Kind::ThinArchive),
            (whole_archive, as_needed, copy_needed, context.static_mode),
            (rank, grouped),
            (file_path.as_path(), context.remap_position),
        ),
        Kind::SharedObject => expand_shared_object(
            context.input,
            (path, file_path.native().then_some(file_path.as_path())),
            Some(dso_name.map(str::as_bytes).unwrap_or_else(|| file_path.as_path().as_os_str().as_encoded_bytes())),
            (as_needed, copy_needed),
            data,
            context.static_mode || link_static,
            (rank, input.grouped),
        ),
        Kind::Bitcode => {
            let storage = context.input.storage();
            let scan = scan_member_retained(storage, path, data)?;
            Ok(RawGroup::One(lto_unit(storage, path, data, scan, false, (0, rank)), data.len() as u64))
        }
        Kind::Unknown => {
            let active = bald_input_script_depth::Active::default();
            let active = context.active.unwrap_or(&active);
            let mapped = context.input.remap_path_at(file_path.as_path(), context.remap_position);
            let _guard = active.enter(&context.input.resolve(&mapped))?;
            let context = ExpansionContext { active: Some(active), ..*context };
            expand_input_script(input, data, &context, depth, cursor)
        }
    }
}

/// Start the largest inputs first. In command-line order, one huge library
/// (Blender's libusd_ms.so: 106k exported symbols, one serial name map) can
/// start last and finish alone; the many small inputs keep their order.
const LARGEST_FIRST_INPUTS: usize = 64;
const LARGE_INPUT_BYTES: u64 = 16 << 20;
fn largest_first<'link, F>(inputs: &[Input], expand_one: &F) -> Vec<Result<RawGroup<'link>>>
where
    F: Fn(usize) -> Result<RawGroup<'link>> + Sync,
{
    let size = |input: &Input| match &input.kind {
        InputKind::File(path) => std::fs::metadata(&**path).map_or(0, |meta| meta.len()),
        InputKind::NativeFile(_) | InputKind::ScriptFile(_) | InputKind::Lib(_) | InputKind::Framework(_) => 0,
    };
    let mut large: Vec<(u64, usize)> = (inputs.par_iter().enumerate())
        .filter_map(|(index, input)| Some((size(input), index)).filter(|&(size, _)| size >= LARGE_INPUT_BYTES))
        .collect();
    if large.is_empty() {
        return (0..inputs.len()).into_par_iter().map(expand_one).collect();
    }
    large.sort_unstable_by_key(|&(size, index)| (std::cmp::Reverse(size), index));
    large.truncate(32);
    let slots: Vec<std::sync::OnceLock<Result<RawGroup<'link>>>> =
        (0..inputs.len()).map(|_| std::sync::OnceLock::new()).collect();
    let mut early = vec![false; inputs.len()];
    for &(_, index) in &large {
        early[index] = true;
    }
    let (cells, early) = (&slots, &early);
    rayon::scope_fifo(|scope| {
        for &(_, index) in &large {
            scope.spawn_fifo(move |_| {
                let _ = cells[index].set(expand_one(index));
            });
        }
        scope.spawn_fifo(move |_| {
            (0..inputs.len()).into_par_iter().filter(|&index| !early[index]).for_each(|index| {
                let _ = cells[index].set(expand_one(index));
            });
        });
    });
    slots.into_iter().map(|slot| slot.into_inner().expect("every input expands")).collect()
}
