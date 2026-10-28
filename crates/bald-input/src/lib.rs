//! Input loading and borrowed parsing with mappings retained in [`LinkStorage`].

use anyhow::{Context, Result, bail};
use bald_error::{ErrorKind, ResultExt as _};
use rayon::prelude::*;
use std::borrow::Cow;
use std::path::{Path, PathBuf};

use bald_input_expansion_group::RawGroup;
use bald_input_expansion_group::opening::GroupEnds;
use bald_input_expansion_group::path::{
    FilePath, library_target, retain_file_path, searched_library,
};
use bald_input_expansion_group::registry::Registry;
use bald_input_expansion_units::kind::{Kind, detect_kind};
use bald_input_expansion_units::{
    binary_input, eager_unit, expand_object, lazy_object, lazy_unit, lto_unit,
};
use bald_input_libsearch::{LibrarySearch, probe};
use bald_input_load::{InputContext, mmap_input, mmap_input_meta_mode};
use bald_input_scan::{is_bitcode, scan_member_retained};
use bald_input_script::ImplicitScript;
use bald_input_storage::LinkStorage;
use bald_input_types::{ExpandedInputs, MemberUnit, RawInput};

use bald_input_archive as archive;
use bald_input_cache_state as cache;
use bald_input_elf32 as elf32;

use bald_args_common::{Input, InputKind};
/// Expand libraries and archives in command-line order, after `preceding`.
/// The driver may interpose an LTO claim pass before parsing the units.
pub fn expand_inputs<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
    preceding: &[RawInput<'link>],
) -> bald_error::Result<Vec<RawInput<'link>>> {
    let base = bald_input_rank::rank_after(preceding);
    expand_inputs_mode(
        input_context,
        inputs,
        lib_dirs,
        static_mode,
        false,
        Some(base),
        &[],
    )
    .map(|expanded| bald_input_dedup::without_preceding_dsos(expanded.units, preceding, input_context.lld()))
    .with_kind(ErrorKind::MalformedInput)
}
/// Expand inputs and retain their object-like byte volume for routing.
pub fn expand_inputs_with_stats<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> bald_error::Result<ExpandedInputs<'link>> {
    expand_inputs_mode(
        input_context,
        inputs,
        lib_dirs,
        static_mode,
        false,
        None,
        &[],
    )
    .with_kind(ErrorKind::MalformedInput)
}
/// Known-length expansion variant that also retains routing statistics.
pub fn expand_inputs_known_lengths_with_stats<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> bald_error::Result<ExpandedInputs<'link>> {
    expand_inputs_mode(
        input_context,
        inputs,
        lib_dirs,
        static_mode,
        true,
        None,
        &[],
    )
    .with_kind(ErrorKind::MalformedInput)
}

/// ELF's opt-in cold format records; ordinary expansion keeps the empty path.
pub fn expand_inputs_with_format_events<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    inputs: &[Input<'arg>],
    lib_dirs: &[PathBuf],
    static_mode: bool,
    known_lengths: bool,
    events: &[bald_script_types::OutputFormatEvent],
) -> bald_error::Result<ExpandedInputs<'link>> {
    expand_inputs_mode(
        input_context,
        inputs,
        lib_dirs,
        static_mode,
        known_lengths,
        None,
        events,
    )
    .with_kind(ErrorKind::MalformedInput)
}

#[derive(Clone, Copy)]
struct ExpansionPath<'link> {
    path: FilePath<'link>,
    dso_name: Option<&'link str>,
    as_needed: bool,
    /// Under `--copy-dt-needed-entries`.
    copy_needed: bool,
    whole_archive: bool,
    binary: bool,
    lazy: bool,
    /// Under a positional `-Bstatic`.
    link_static: bool,
    /// The input's place in the archive scan (`Origin::rank`).
    rank: u32,
    /// Read in a group: a script's entries share `rank`.
    grouped: bool,
    /// GNU checks explicit script entries against the output before loading.
    checks_entries: bool,
    script_applied: bool,
}

struct ExpansionContext<'work, 'link> {
    source_inputs: &'work [Input<'link>],
    format_fallback: &'work std::sync::OnceLock<String>,
    trailing: Option<(&'work Input<'link>, u32)>,
    deferred_floor: &'work std::sync::OnceLock<Option<u32>>,
    input: &'work InputContext<'link>,
    libraries: &'work LibrarySearch<'work>,
    static_mode: bool,
    prefer_known_len: bool,
    dependency_group: (usize, usize),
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
    // Resolve and expand in parallel; report errors in command-line order.

    let libraries = LibrarySearch::new(lib_dirs).with_target(library_target(input_context, inputs));
    let deferred_floor = std::sync::OnceLock::new();
    let format_fallback = std::sync::OnceLock::new();
    let context = ExpansionContext {
        source_inputs: inputs,
        format_fallback: &format_fallback,
        trailing: inputs
            .last()
            .zip(ranks.last())
            .map(|(input, &rank)| (input, rank)),
        deferred_floor: &deferred_floor,
        input: input_context,
        libraries: &libraries,
        static_mode,
        prefer_known_len,
        dependency_group: (input_context.begin_dependency_batch(), 0),
        after_default: false,
        memory: input_context
            .script_memory()
            .and_then(|order| order.initial.as_ref()),
    };
    let resolve = |input, libraries: &LibrarySearch<'_>| {
        resolve_input(input_context, static_mode, input, libraries)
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
    // Indexed results avoid Rayon merge buffers; report errors in input order.
    let mut groups: Vec<Result<RawGroup<'link>>> = inputs
        .par_iter()
        .zip(&ranks)
        .enumerate()
        .map(|(index, input)| {
            if let InputKind::ScriptFile(file) = &input.0.kind
                && file.producer
            {
                return Ok(RawGroup::producer(file, input.0, *input.1));
            }
            let input = resolve(input, &libraries)?;
            let context = ExpansionContext {
                dependency_group: (context.dependency_group.0, index),
                ..context
            };
            if input.binary {
                input_context.note_dependency_order(input.path.as_path(), context.dependency_group);
                return binary_input(input_context, input.path, input.rank);
            }
            expand_path(input, &context, 0, &mut { input.rank })
        })
        .collect();
    // Repair script-dependent searches in encounter order after the parallel
    // object/archive fast path. A successful script must also be reconsidered:
    // an earlier SEARCH_DIR takes precedence over that script's own directories.
    let mut script_dirs = input_context.script_search_dirs();
    let mut memory = context.memory.cloned();
    let mut memory_cursor = 0;
    for (index, group) in groups.iter_mut().enumerate() {
        if let Some(order) = input_context.script_memory() {
            order
                .advance(&mut memory_cursor, index, &mut memory)
                .map_err(anyhow::Error::msg)?;
        }
        if (group.is_ok() && !matches!(group, Ok(RawGroup::Script(..))))
            || matches!(&inputs[index].kind, InputKind::ScriptFile(file) if file.producer)
        {
            continue;
        }
        let limit = script_dirs.partition_point(|&(position, _)| position < index);
        if memory.is_none()
            && (limit == 0
                || group.as_ref().is_ok_and(|g| {
                    g.search_dirs_redundant(libraries.dirs(), &script_dirs[..limit])
                }))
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
            ..context
        };
        input_context.forget_search_dirs(index);
        *group = resolve((&inputs[index], &ranks[index]), &search)
            .and_then(|input| expand_path(input, &searched, 0, &mut { input.rank }));
        if let Ok(group) = group {
            group.observe_memory(&mut memory);
        }
        // Retrying can reach nested scripts that the speculative expansion
        // could not open; their directories apply to subsequent input scripts.
        script_dirs = input_context.script_search_dirs();
    }
    if let Some(order) = input_context.script_memory() {
        order
            .advance(&mut memory_cursor, inputs.len(), &mut memory)
            .map_err(anyhow::Error::msg)?;
    }
    let mut literal_bindings = None;
    if let Some(mut registry) = Registry::new(&mut groups, inputs) {
        let (positions, script_dirs): (Vec<_>, Vec<_>) =
            input_context.script_search_dirs().into_iter().unzip();
        let base_dirs = libraries.dirs().len();
        let all_dirs: Vec<_> = libraries
            .dirs()
            .iter()
            .cloned()
            .chain(script_dirs)
            .collect();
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
                    ..context
                };
                let resolved = std::iter::once(pending.path.clone())
                    .chain(dirs.iter().map(|dir| dir.join(&pending.path)))
                    .find_map(|candidate| probe(input_context, candidate).ok())
                    .unwrap_or(pending.path);
                let mode = pending.mode;
                input_context
                    .check_not_output(&pending.registration.to_string_lossy(), &resolved)?;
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
                    },
                    &searched,
                    mode.depth + 1,
                    cursor,
                )
            })?;
        }
        literal_bindings = Some(registry.finish(&mut groups));
    }
    let cap = groups
        .iter()
        .map(|g| g.as_ref().map_or(0, RawGroup::len))
        .sum();
    let object_bytes = if collect_stats {
        groups.iter().fold(0u64, |bytes, group| {
            bytes.saturating_add(group.as_ref().map_or(0, RawGroup::object_bytes))
        })
    } else {
        0
    };
    let mut out = Vec::with_capacity(cap);
    let mut group_ends = GroupEnds::new(inputs, &groups);
    let mut scripts = Vec::new();
    let storage = input_context.storage();
    // Move later inputs past any ranks consumed by a script's entries.
    let mut renumber = bald_input_rank::Renumber::default();
    let mut deferred = Vec::new();
    let mut formats = format_events.iter().cloned().peekable();
    for (index, g) in groups.into_iter().enumerate() {
        if !format_events.is_empty() {
            bald_input_script::push_format_events(&mut formats, index, true, &mut scripts);
        }
        let g = g?;
        let before = out.len();
        group_ends.before(inputs[index].group, before);
        if !input_context.lld()
            && !inputs[index].script_applied
            && matches!(&g, RawGroup::Script(_, _, scripts, _) if scripts.iter().any(|s| s.sections.is_some()))
        {
            deferred.push((index, g));
            continue;
        }
        g.place(
            storage,
            &mut ranks[index],
            &mut renumber,
            &mut out,
            &mut scripts,
        )?;
        group_ends.after(inputs[index].group, before, out.len());
    }
    // GNU finishes the argv walk before opening implicit scripts' new inputs.
    for (index, g) in deferred {
        let before = out.len();
        g.place(
            storage,
            &mut ranks[index],
            &mut renumber,
            &mut out,
            &mut scripts,
        )?;
        group_ends.after(inputs[index].group, before, out.len());
    }
    if !format_events.is_empty() {
        bald_input_script::push_format_events(&mut formats, inputs.len(), true, &mut scripts);
        anyhow::ensure!(
            formats.peek().is_none(),
            "script format event exceeds input list"
        );
    }
    group_ends.assign(inputs, &mut scripts);
    // Literal registrations can distinguish equal-named lazy candidates.
    let dedup_bytes = if literal_bindings.is_some() {
        0
    } else {
        object_bytes
    };
    let removed =
        bald_input_expansion_group::deduplicate(input_context.lld(), &mut out, dedup_bytes, &mut ranks, &mut scripts);
    if let Some(bindings) = literal_bindings {
        scripts.push(ImplicitScript {
            bindings: Some(bindings),
            ..Default::default()
        });
    }
    Ok(ExpandedInputs {
        input_positions: ranks,
        units: out,
        object_bytes: object_bytes.saturating_sub(removed),
        scripts,
    })
}
/// An input's path and flags: a `-l` searched in `libraries`. Inlined into
/// both the parallel pass and the script-directory retry.
#[inline(always)]
fn resolve_input<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    static_mode: bool,
    (input, &rank): (&Input<'arg>, &u32),
    libraries: &LibrarySearch<'_>,
) -> Result<ExpansionPath<'link>> {
    // Direct files stay borrowed; resolved -l paths use link storage.
    let (p, dso_name): (FilePath<'link>, Option<&'link str>) = match &input.kind {
        InputKind::File(Cow::Borrowed(p)) => (FilePath::Text(p), None),
        InputKind::NativeFile(path) => (
            FilePath::Native(input_context.storage().retain(path.clone())),
            None,
        ),
        InputKind::File(Cow::Owned(p)) => (
            FilePath::Text(retain_string(input_context.storage(), p.clone())),
            None,
        ),
        InputKind::Lib(name) => {
            let resolved = libraries.find(
                input_context,
                name,
                input.link_static || (static_mode && input_context.lld()),
            )?;
            searched_library(input_context.storage(), name, resolved)
        }
        InputKind::ScriptFile(file) => (
            retain_file_path(input_context.storage(), file.path.clone()),
            None,
        ),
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
        // --whole-archive leaves --start-lib objects lazy, as in lld.
        lazy: input.lazy,
        link_static: input.link_static,
        rank,
        grouped: input.group != 0,
        checks_entries: !input.direct,
        script_applied: input.script_applied,
    })
}

fn retain_string(storage: &LinkStorage, value: String) -> &str {
    storage.retain(value).as_str()
}

fn expand_archive<'link>(
    input_context: &InputContext<'link>,
    path: &'link str,
    data: &'link [u8],
    thin: bool,
    whole_archive: bool,
    rank: u32,
    source_path: &Path,
) -> Result<RawGroup<'link>> {
    let storage = input_context.storage();
    let archive::ExpandedArchive {
        members,
        member_bytes,
    } = archive::parse_archive_at_path_with_stats(input_context, path, source_path, data, thin)?;
    let min_len = bald_performance_policy::extraction::PRODUCTION.archive_expansion_min_len(
        thin,
        members.len(),
        data.len(),
        rayon::current_num_threads,
    );
    let archive_name_len = u32::try_from(path.len()).context("archive path length overflow")?;
    let rlib = path.ends_with(".rlib");
    members
        .into_par_iter()
        .with_min_len(min_len)
        .map(|member| {
            if whole_archive {
                let recorder = cache::CacheRecorder::disabled();
                return eager_unit(
                    storage,
                    recorder,
                    member.name,
                    member.data,
                    None,
                    (archive_name_len, rank),
                );
            }
            // Foreign members cannot define an ELF symbol and never extract.
            let foreign = !member.data.starts_with(b"\x7fELF") && !is_bitcode(member.data);
            if foreign || (rlib && member.name.ends_with("(lib.rmeta)")) {
                // SAFETY: metadata teardown does not read borrowed input.
                return Ok(RawInput::Member(storage.with_arena(|arena| unsafe {
                    arena.boxed_borrowed(MemberUnit {
                        has_deplibs: false,
                        name: member.name,
                        archive_name_len,
                        rank,
                        read_until: rank.into(),
                        data: member.data,
                        syms: &[],
                        meta: &[],
                    })
                })));
            }
            lazy_unit(storage, member.name, member.data, (archive_name_len, rank))
        })
        .collect::<Result<_>>()
        .map(|units| RawGroup::Many(units, member_bytes))
}
fn expand_shared_object<'link>(
    context: &InputContext<'link>,
    path: (&'link str, Option<&'link Path>),
    dso_name: Option<&'link [u8]>,
    (as_needed, copy_needed): (bool, bool),
    data: &'link [u8],
    static_mode: bool,
    (rank, grouped): (u32, bool),
) -> Result<RawGroup<'link>> {
    let (path, native) = path;
    let storage = context.storage();
    if static_mode {
        bail!("attempted static link of dynamic object `{path}`");
    }
    let data = if elf32::needs_transcoding(data) {
        elf32::transcode(storage, path, data)?
    } else {
        data
    };
    let mut dso = bald_dynamic::SharedObject::parse_with_policy(
        storage,
        path.to_string(),
        dso_name.unwrap_or(path.as_bytes()),
        data,
        as_needed,
        context.lld(),
    )?;
    if !context.lld() && dso.is_pie {
        bail!("cannot use executable file '{path}' as input to a link");
    }
    dso.copy_needed = copy_needed;
    (dso.rank, dso.grouped) = (rank, grouped);
    if let Some(native) = native {
        context
            .native_sources()
            .note(dso.source_identity(), &dso.name, native);
    }
    Ok(RawGroup::One(RawInput::Dso(Box::new(dso)), 0))
}

/// `cursor` is the last rank taken so far, which each entry outside a group
/// moves on.
fn expand_input_script<'link>(
    input: ExpansionPath<'link>,
    data: &'link [u8],
    context: &ExpansionContext<'_, 'link>,
    depth: u32,
    cursor: &mut u32,
) -> Result<RawGroup<'link>> {
    let ExpansionPath {
        path,
        as_needed,
        whole_archive,
        link_static,
        mut rank,
        grouped,
        lazy,
        checks_entries,
        ..
    } = input;
    let parent = bald_script_text::script_parent(path.as_path());
    // GNU keeps the implicit script's directory spelling in INPUT names.
    // A script in the working directory opens `./a.o`, which deliberately
    // differs from `a.o` for exact file selectors and EXCLUDE_FILE.
    let input_parent =
        if !input.script_applied && !context.input.lld() && parent.as_os_str().is_empty() {
            Path::new(".")
        } else if input.script_applied && !context.input.lld() {
            Path::new("")
        } else {
            parent
        };
    let included = std::cell::RefCell::new(std::collections::BTreeMap::new());
    // INCLUDE searches cwd then -L; its actual opening path supplies LLD's
    // INPUT base and is an input of the relink cache.
    let load = |name: &Path| -> bald_error::Result<Vec<u8>> {
        let found = std::iter::once(name.to_path_buf())
            .chain(
                context
                    .libraries
                    .all_dirs(context.input)
                    .map(|dir| dir.join(name)),
            )
            .find_map(|candidate| probe(context.input, candidate).ok())
            .unwrap_or_else(|| PathBuf::from(name));
        included.borrow_mut().insert(
            name.as_os_str().to_owned(),
            std::sync::Arc::<Path>::from(found.as_path()),
        );
        let text = mmap_input(context.input, &found)
            .map(|data| data.to_vec())
            .with_context(|| format!("cannot read INCLUDEd script {}", found.display()))
            .with_kind(ErrorKind::Environment)?;
        Ok(text)
    };
    let Some(mut script) = bald_input_script::parse_with_memory(
        data,
        Some(&load),
        context.input.lld(),
        context.input.script_pages(),
        if input.script_applied {
            None
        } else {
            context.memory
        },
    )
    .with_context(|| format!("{}: invalid linker script", path.as_path().display()))?
    else {
        bail!("{}: unrecognized file type", path.as_path().display());
    };
    if !input.script_applied && (depth != 0 || checks_entries || input.dso_name.is_some()) {
        bald_input_libsearch::check_input_format(
            &script,
            context.input,
            context.source_inputs,
            context.format_fallback,
        )
        .with_context(|| format!("{}: incompatible input script", path.as_path().display()))?;
    }
    // GNU registers literals independently of INPUT's eventual opening names.
    // Only new literal producers bypass the implicit script's directory.
    let literals = if !input.script_applied && !context.input.lld() {
        bald_input_script::registration::literals(&script)?
    } else {
        Vec::new()
    };
    // LLD walks INPUT scripts before later OUTPUT directives. Keep this
    // directive separate from the script's already-applied layout options.
    let mut output = context.input.lld().then(|| script.output.take()).flatten();
    let output_after = script.output_after_inputs;
    let input_count = script.inputs.len();
    let formats = if context.input.lld() {
        std::mem::take(&mut script.output_formats)
    } else {
        Vec::new()
    };
    let mut formats = formats.into_iter().peekable();
    let mut next_directive =
        bald_input_script::next_directive(&mut formats, output.is_some(), output_after);
    let mut memory = bald_script_types::memory::Memory::capture(script.sections.as_ref())
        .or_else(|| context.memory.cloned());
    let (mut scripts, command_order) = bald_input_script::ordered_directives(
        path.name(context.input.storage()),
        &mut script,
        input.script_applied,
        context.input.lld(),
        context.dependency_group.1,
    )?;
    let after_default = bald_input_script::opening::inherit(
        &mut scripts,
        context.after_default,
        context.input.lld(),
    );
    let context = &ExpansionContext {
        after_default,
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
            bald_input_expansion_group::path::trailing_object_floor(context.input, context.trailing)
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
    // SEARCH_DIR adds to the end of the path, for this script's libraries
    // and the ones the scripts it names name.
    let (dirs, libraries, searched);
    context
        .input
        .note_search_dirs(rank, context.dependency_group.1, &script.search_dirs);
    let context = match script.search_dirs.is_empty() {
        true => context,
        false => {
            dirs = (context.libraries.dirs().iter().cloned())
                .chain(script.search_dirs.iter().map(PathBuf::from))
                .collect::<Vec<_>>();
            libraries = LibrarySearch::new(&dirs).with_target(context.libraries.target());
            searched = ExpansionContext {
                libraries: &libraries,
                ..*context
            };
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
            context
                .input
                .literal_input_mode()
                .unwrap_or(bald_args_common::NamedFilePosition {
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
    // INPUT entries take ranks in turn; a GROUP shares one rank.
    let mut last = 0;
    for (index, entry) in script.inputs.into_iter().enumerate() {
        groups.enter(entry.group, units.len(), &mut scripts);
        if index == next_directive {
            if index == output_after {
                bald_input_script::push_output_directive(&mut scripts, &mut output);
            }
            bald_input_script::push_format_events(
                &mut formats,
                index,
                input.script_applied,
                &mut scripts,
            );
            next_directive =
                bald_input_script::next_directive(&mut formats, output.is_some(), output_after);
        }
        let previous = std::mem::replace(&mut last, entry.group);
        if !grouped && (entry.group == 0 || entry.group != previous) {
            *cursor = cursor.checked_add(2).context("too many inputs to order")?;
        }
        let at = if grouped { rank } else { *cursor };
        let storage = context.input.storage();
        // A script's -l is searched like the command line's, under the
        // -Bstatic in force where the script was read.
        let (resolved, dso_name) =
            if let Some(lib) = entry.path.to_str().and_then(|path| path.strip_prefix("-l")) {
                let found = (context.libraries).find(
                    context.input,
                    lib,
                    link_static || (context.static_mode && context.input.lld()),
                )?;
                let (path, identity) = searched_library(storage, lib, found);
                (path, identity)
            } else {
                let direct = context.input.script_input_path(path.as_path(), &entry.path);
                // A relative entry: next to the script, then in the working
                // directory, then on the -L path, as GNU ld and lld search.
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
                        // Cloning "." then appending reallocates for every entry.
                        let mut local = PathBuf::with_capacity(entry.path.as_os_str().len() + 2);
                        local.push(parent);
                        local.push(&entry.path);
                        local
                    } else {
                        parent.join(&entry.path)
                    };
                    probe(context.input, local)
                        .or_else(|_| probe(context.input, direct.clone()))
                        .unwrap_or_else(|_| {
                            context
                                .libraries
                                .all_dirs(context.input)
                                .map(|dir| dir.join(&entry.path))
                                .find_map(|candidate| probe(context.input, candidate).ok())
                                .unwrap_or(direct)
                        })
                };
                if checks_entries {
                    context
                        .input
                        .check_not_output(&entry.path.to_string_lossy(), &resolved)?;
                }
                (retain_file_path(storage, resolved), None)
            };
        let nested = ExpansionContext {
            memory: memory.as_ref(),
            ..*context
        };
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
            },
            &nested,
            depth + 1,
            cursor,
        )?;
        nested_scripts |= matches!(group, RawGroup::Script(..));
        group.observe_memory(&mut memory);
        if let Some(plan) = &mut registrations {
            plan.inputs.push(bald_input_script::registration::Entry {
                path: entry.path,
                units: units.len()
                    ..units.len()
                        + if matches!(group, RawGroup::Script(..)) {
                            0
                        } else {
                            group.len()
                        },
            });
        }
        object_bytes = object_bytes.saturating_add(group.object_bytes());
        group.push_into(&mut units, &mut scripts);
        if command_order.is_some() {
            bald_input_script::CommandOrder::push_after(&command_order, index, &mut scripts);
            bald_input_script::CommandOrder::load_after(
                &command_order,
                index,
                units.len(),
                &mut scripts,
            );
        }
    }
    if let Some(mut plan) = registrations {
        plan.at = units.len();
        scripts[0].registration = Some(Box::new(plan));
    }
    groups.finish(units.len(), &mut scripts);
    bald_input_script::push_output_directive(&mut scripts, &mut output);
    bald_input_script::push_format_events(
        &mut formats,
        input_count,
        input.script_applied,
        &mut scripts,
    );
    if depth == 0
        && !input.script_applied
        && !nested_scripts
        && included.borrow().is_empty()
        && let Some(first) = scripts.first_mut()
    {
        first.replay_search_dirs = Some(script.search_dirs);
    }
    Ok(RawGroup::Script(units, object_bytes, scripts, *cursor))
}

fn expand_path<'link>(
    input: ExpansionPath<'link>,
    context: &ExpansionContext<'_, 'link>,
    depth: u32,
    cursor: &mut u32,
) -> Result<RawGroup<'link>> {
    context
        .input
        .note_dependency_order(input.path.as_path(), context.dependency_group);
    let ExpansionPath {
        path,
        dso_name,
        as_needed,
        copy_needed,
        whole_archive,
        link_static,
        lazy,
        rank,
        ..
    } = input;
    if depth > 8 {
        bail!(
            "{}: linker scripts nested too deeply",
            path.as_path().display()
        );
    }
    // A script's entry under `TARGET(binary)`.
    if input.binary {
        return binary_input(context.input, path, rank);
    }
    // A command-line input (not a -l search, which GNU ld exempts) must not
    // be the output; a script's entries are checked by the name it gives
    // them, when GNU ld would (`checks_entries`).
    let named = depth == 0 && dso_name.is_none();
    let (data, time) = mmap_input_meta_mode(
        context.input,
        path.as_path(),
        context.prefer_known_len,
        named,
    )?;
    let file_path = path;
    let path = path.name(context.input.storage());
    if file_path.native() {
        context.input.storage().note_native_name(
            path,
            file_path.as_path().as_os_str().as_encoded_bytes().to_vec(),
            0,
        );
    }
    match detect_kind(data) {
        Kind::Object | Kind::Bitcode if lazy => {
            lazy_object(context.input.storage(), path, data, rank)
        }
        Kind::Object => expand_object(context.input, path, data, time, rank, !file_path.native()),
        Kind::Archive => expand_archive(
            context.input,
            path,
            data,
            false,
            whole_archive,
            rank,
            file_path.as_path(),
        ),
        Kind::ThinArchive => expand_archive(
            context.input,
            path,
            data,
            true,
            whole_archive,
            rank,
            file_path.as_path(),
        ),
        Kind::SharedObject => expand_shared_object(
            context.input,
            (path, file_path.native().then_some(file_path.as_path())),
            Some(
                dso_name
                    .map(str::as_bytes)
                    .unwrap_or_else(|| file_path.as_path().as_os_str().as_encoded_bytes()),
            ),
            (as_needed, copy_needed),
            data,
            context.static_mode || link_static,
            (rank, input.grouped),
        ),
        Kind::Bitcode => {
            let storage = context.input.storage();
            let scan = scan_member_retained(storage, path, data)?;
            Ok(RawGroup::One(
                lto_unit(storage, path, data, scan, false, (0, rank)),
                data.len() as u64,
            ))
        }
        Kind::Unknown => expand_input_script(input, data, context, depth, cursor),
    }
}
