//! COMMON reachability and archive visibility before output allocation.

pub mod gc_exports;
pub mod targets;
pub mod warnings;

use anyhow::Result;
use bald_elf_types::{SHF_ALLOC, SHN_UNDEF, STB_WEAK};
use bald_input_origin::archive_member_is_excluded;
use bald_input_types::FileRef;
use bald_resolve_types::{Definition, Resolution, merge_visibility};
use bald_script_sections::{Command, Place, SecCommand, Sections};
use rustc_hash::{FxHashMap, FxHashSet};

/// GNU executable defaults replace input definitions before COMMON allocation
/// and relocation binding. Bytes already folded by the assembler stay intact.
pub fn default_bounds(script: Option<&Sections>, resolution: &mut Resolution<'_>, partial: bool) {
    if partial || script.is_none_or(|s| !s.default_overrides(b"_end")) {
        return;
    }
    for name in [b"_end".as_slice(), b"_edata", b"__bss_start"] {
        if let Some(index) = resolution.lookup_idx(name) {
            resolution.globals[index.index()].def = Definition::LinkerDefined;
        }
    }
}

/// Archive-only policy stays behind one optional reference on ordinary links.
pub struct ArchiveVisibility<'a> {
    pub libraries: &'a [String],
    pub lto_symbols: &'a FxHashSet<Vec<u8>>,
}
impl<'a> ArchiveVisibility<'a> {
    pub fn new(libraries: &'a [String], lto_symbols: &'a FxHashSet<Vec<u8>>) -> Option<Self> {
        (!libraries.is_empty() || !lto_symbols.is_empty()).then_some(Self { libraries, lto_symbols })
    }
}

/// Original COMMON chronology is separate from generated object order.
pub struct CommonOwners<'a> {
    pub dsos: &'a [bald_dynamic::SharedObject<'a>],
    pub file_positions: &'a [usize],
    pub dso_positions: &'a [usize],
    pub original: &'a [(Vec<u8>, bool)],
}

/// Excluded archive declarations constrain visibility even when another input
/// supplies the final strong or largest COMMON definition.
pub fn hide_excluded(
    files: &[FileRef<'_>],
    resolution: &mut Resolution<'_>,
    libraries: &[String],
    discarded: &[Option<Vec<bool>>],
    lto_symbols: &FxHashSet<Vec<u8>>,
    lld: bool,
    commons: CommonOwners<'_>,
) {
    if libraries.is_empty() && lto_symbols.is_empty() {
        return;
    }
    let original: FxHashMap<_, _> = commons
        .original
        .iter()
        .filter_map(|(name, excluded)| {
            let id = resolution.lookup_idx(name)?;
            (lld && matches!(resolution.globals[id.index()].def, Definition::Common { .. })).then_some((id, *excluded))
        })
        .collect();
    let common_owners = (lld && resolution.has_common).then(|| {
        if commons.dsos.is_empty() {
            bald_layout_common_storage::owners(files, resolution)
        } else {
            bald_lld_common_owners::owners(
                files,
                resolution,
                commons.dsos,
                commons.file_positions,
                commons.dso_positions,
                discarded,
            )
        }
    });
    for (index, file) in files.iter().enumerate() {
        if !archive_member_is_excluded(file.name, file.origin.archive_name_len(), libraries, lld) {
            continue;
        }
        for (local, (symbol, &id)) in
            file.symbols[file.first_global..].iter().zip(resolution.file_globals[index].iter()).enumerate()
        {
            // GNU treats definitions discarded with their COMDAT as undefined:
            // they cannot constrain the winning object's exported visibility.
            if !lld
                && file
                    .sym_real_section(file.first_global + local)
                    .is_some_and(|section| discarded[index].as_ref().is_some_and(|mask| mask[section.index()]))
            {
                continue;
            }
            if symbol.st_shndx != SHN_UNDEF {
                let global = &mut resolution.globals[id.index()];
                // Wrapping redirects a definition's file mapping to the
                // wrapper. Archive exclusion still belongs to its own name.
                if lld && global.name() != file.global_name(file.first_global + local) {
                    continue;
                }
                // A script assignment has replaced this archive definition.
                // Its export policy belongs to the new linker-owned symbol.
                if lld && matches!(global.def, Definition::LinkerDefined) {
                    continue;
                }
                // With --allow-multiple-definition, a rejected strong
                // definition has no effect. Weak and COMMON declarations
                // still constrain the merged symbol's visibility.
                if (lld || (!symbol.is_common() && symbol.binding() != STB_WEAK))
                    && matches!(global.def, Definition::Section(def) if def.file.index() != index)
                {
                    continue;
                }
                // Codegen can reorder or merge original native/IR COMMONs.
                // Their retained owner decision replaces emitted file ownership.
                if original.contains_key(&id) {
                    continue;
                }
                if lld
                    && matches!(global.def, Definition::Common { .. })
                    && common_owners
                        .as_ref()
                        .and_then(|owners| owners.get(&id))
                        .is_none_or(|owner| owner.file.index() != index)
                {
                    continue;
                }
                // Only these visibilities change. The new HIDDEN state also
                // proves that a duplicate visit needs no second saved value.
                if lld && matches!(global.visibility(), 0 | 3) {
                    resolution.excluded_visibility.get_or_insert_with(Default::default).push((id, global.visibility()));
                }
                global.visibility = merge_visibility(global.visibility(), 2);
            }
        }
    }
    for name in lto_symbols {
        if let Some(id) = resolution.lookup_idx(name) {
            if lld
                && (matches!(resolution.globals[id.index()].def, Definition::LinkerDefined)
                    || resolution.is_defsym_alias(id))
            {
                continue;
            }
            // A claimed GNU name can be the lookup alias of its emitted @@ definition.
            // Follow the exact selected symbol record, never another matching basename.
            let canonical = match resolution.globals[id.index()].def {
                Definition::Section(def) if !resolution.is_defsym_alias(id) => def
                    .sym
                    .index()
                    .checked_sub(files[def.file.index()].first_global)
                    .and_then(|local| resolution.file_globals[def.file.index()].get(local))
                    .copied()
                    .filter(|&other| other != id
                            && matches!(resolution.globals[other.index()].def, Definition::Section(selected) if selected == def)
                            && resolution.globals[other.index()].name().split(|&b| b == b'@').next()
                                == resolution.globals[id.index()].name().split(|&b| b == b'@').next()),
                Definition::Section(_)
                | Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => None,
            };
            for id in std::iter::once(id).chain(canonical) {
                if original.contains_key(&id) {
                    continue;
                }
                let global = &mut resolution.globals[id.index()];
                // Only these visibilities change. The new HIDDEN state also
                // proves that a duplicate visit needs no second saved value.
                if lld && matches!(global.visibility(), 0 | 3) {
                    resolution.excluded_visibility.get_or_insert_with(Default::default).push((id, global.visibility()));
                }
                global.visibility = merge_visibility(global.visibility(), 2);
            }
        }
    }
    for (id, excluded) in original {
        if !excluded {
            continue;
        }
        let global = &mut resolution.globals[id.index()];
        if matches!(global.visibility(), 0 | 3) {
            resolution.excluded_visibility.get_or_insert_with(Default::default).push((id, global.visibility()));
        }
        global.visibility = merge_visibility(global.visibility(), 2);
    }
}

pub struct Roots<'a> {
    pub lld: bool,
    pub entry: &'a [u8],
    pub undefined: &'a [bald_script_name::Name],
    pub header_roots: &'a [&'a str],
    pub keep_exported: bool,
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
    pub script: Option<&'a Sections>,
    pub version_script: Option<&'a bald_version_script::VersionScript>,
}

/// GNU collects COMMON as one virtual input section per owning file. Mark
/// those blocks from roots and retained references after section GC settles.
pub fn collect(
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    resolution: &mut Resolution<'_>,
    roots: Roots<'_>,
) -> Result<()> {
    if !resolution.has_common {
        return Ok(());
    }
    let owners = bald_layout_common_storage::owners(files, resolution);
    let slot = |id: bald_input_types::GlobalId, owner: &bald_input_types::InputSymbolId| {
        if roots.lld { id.index() } else { owner.file.index() }
    };
    let mut live = vec![false; if roots.lld { resolution.globals.len() } else { files.len() }];
    for (&id, owner) in &owners {
        let global = &resolution.globals[id.index()];
        let file = files[owner.file.index()];
        let exported = (roots.keep_exported
            || roots.dynamic_list.is_some_and(|list| list.matches(global.name(), true)))
            && matches!(global.visibility(), 0 | 3)
            && roots.version_script.is_none_or(|script| {
                script.classify_global(&resolution.globals, id.index(), global.name(), true).is_some()
            });
        let kept = roots.script.is_some_and(|script| {
            let source = file.origin.source(file.name);
            let place = script.common_place_for(Some(source));
            !matches!(place, Some(Place::Discard)) && (matches!(place, Some(Place::Into { keep: true, .. }))
                || script.commands().iter().any(|c| matches!(c, Command::Output(o) if o.body.iter().any(|c|
                    matches!(c, SecCommand::Input(s) if s.keep && s.common && s.matches_common_file(source) && s.matches_flags(0))))))
        });
        if exported || kept {
            live[slot(id, owner)] = true;
        }
    }
    for name in std::iter::once(roots.entry)
        .chain(roots.undefined.iter().map(|name| name.as_bytes()))
        .chain(roots.header_roots.iter().map(|name| name.as_bytes()))
    {
        if let Some(id) = resolution.lookup_idx(name)
            && let Some(owner) = owners.get(&id)
        {
            live[slot(id, owner)] = true;
        }
    }
    for &id in resolution.dso_name_globals.iter().flatten() {
        if let Some(owner) = owners.get(&id)
            && matches!(resolution.globals[id.index()].visibility(), 0 | 3)
        {
            live[slot(id, owner)] = true;
        }
    }
    if owners.iter().all(|(&id, owner)| live[slot(id, owner)]) {
        return Ok(());
    }
    // References from live allocated sections, found per file in parallel;
    // the first failing file in link order reports, as a serial walk would.
    let referenced: Vec<Result<Vec<usize>>> = {
        use rayon::prelude::*;
        let resolution = &*resolution;
        (files.par_iter().enumerate())
            .map(|(index, file)| {
                let mut slots = Vec::new();
                if file.alloc_rela_count == 0
                    || !resolution.file_globals[index].iter().any(|id| owners.contains_key(id))
                {
                    return Ok(slots);
                }
                for (section, header) in file.sections.iter().enumerate() {
                    if header.sh_flags & SHF_ALLOC == 0 || discarded[index].as_ref().is_some_and(|mask| mask[section]) {
                        continue;
                    }
                    for relocation in file.relas_for(section)? {
                        if let Some(local) = (relocation.sym() as usize).checked_sub(file.first_global)
                            && let Some(&id) = resolution.file_globals[index].get(local)
                            && let Some(owner) = owners.get(&id)
                        {
                            slots.push(slot(id, owner));
                        }
                    }
                }
                Ok(slots)
            })
            .collect()
    };
    for slots in referenced {
        for slot in slots? {
            live[slot] = true;
        }
    }
    for (id, _) in owners.iter().filter(|(id, owner)| !live[slot(**id, owner)]) {
        let global = &mut resolution.globals[id.index()];
        if let Definition::Common { size, .. } = global.def {
            global.def = Definition::DiscardedCommon { size };
        }
    }
    resolution.has_common = owners.iter().any(|(&id, owner)| live[slot(id, owner)]);
    Ok(())
}

/// GNU roots dynamic-list names only when a dynamic symbol table can exist.
pub fn dynamic_list(args: &bald_args_elf::ElfArgs, has_dsos: bool) -> Option<&bald_version_script::DynamicList> {
    args.dynamic.dynamic_list.as_ref().filter(|_| {
        args.linking.ld_lld
            || has_dsos
            || !matches!(args.output_kind, bald_args_elf::OutputKind::Executable)
            || args.layout.dynamic_linker.is_empty()
    })
}

/// Warn and ignore weak-import switches that the GNU backend does not
/// implement, and, as GNU ld does, `-z dynamic-undefined-weak` in an
/// executable without an interpreter, whose undefined weaks resolve to zero.
pub fn dynamic_undefined_weak(
    args: &bald_args_elf::ElfArgs,
    arch: bald_elf_types::Arch,
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Option<bool> {
    use bald_args_elf::OutputKind;
    let no_interpreter =
        matches!(args.output_kind, OutputKind::Executable | OutputKind::Pie) && args.layout.dynamic_linker.is_empty();
    let requested = args.linking.z_flags.symbols.dynamic_undefined_weak;
    requested_undefined_weak(requested, (arch, args.linking.ld_lld, no_interpreter), diagnostics)
}

/// [`dynamic_undefined_weak`] from its inputs: the request, the target,
/// whether the link is ld.lld's, and whether an executable has no interpreter.
pub fn requested_undefined_weak(
    requested: Option<bool>,
    (arch, lld, no_interpreter): (bald_elf_types::Arch, bool, bool),
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Option<bool> {
    if !lld
        && (!targets::dynamic_undefined_weak_supported(arch) || no_interpreter && requested == Some(true))
        && let Some(dynamic) = requested
    {
        let keyword = if dynamic { "dynamic-undefined-weak" } else { "nodynamic-undefined-weak" };
        diagnostics.warn(format_args!("-z {keyword} ignored"));
        None
    } else {
        requested
    }
}
