//! Allocate file-selected COMMON through ordinary section placement. The
//! unqualified COMMON fast path continues to allocate one replayed block.

pub mod large;

use anyhow::Result;
use bald_args_elf::SortCommon;
use bald_elf_abi::{Shdr, Sym};
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHN_COMMON, SHT_NOBITS, STB_GLOBAL, STT_OBJECT};
use bald_error::implementation::integer_context as int_context;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileId, FileRef, GlobalId, InputSymbolId, ObjectFile, SymbolId};
use bald_resolve_types::{Definition, Resolution};
use bald_script_sections::{Command, Place, SecCommand, Sections};
use bald_section_class::SectionClass;
use bytemuck::Zeroable;
use rustc_hash::FxHashMap;

/// The end of the TLS commons among `common_offsets` (their block offsets),
/// which sizes the TLS image they extend; 0 with none.
pub fn tls_bytes(common_offsets: &[(GlobalId, u64)], resolution: &Resolution<'_>) -> u64 {
    common_offsets
        .iter()
        .filter_map(|(id, off)| {
            let g = &resolution.globals[id.index()];
            match g.def {
                Definition::Common { size, .. } if g.tls & bald_resolve_types::TLS_COMMON != 0 => Some(off + size),
                Definition::Section(_)
                | Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => None,
            }
        })
        .max()
        .unwrap_or(0)
}
/// File selectors make ownership relevant, even when later specs are universal.
fn class_common(script: &Sections) -> bool {
    script
        .classes
        .as_deref()
        .is_some_and(|classes| classes.values().any(|class| class.inputs.iter().any(|input| input.common)))
}
pub fn selected(script: &Sections) -> bool {
    if class_common(script) {
        return true;
    }
    let specific = |spec: &bald_script_sections::InputSpec| {
        spec.common
            && (!spec.file.is_any()
                || !spec.exclude.is_empty()
                || !spec.sections.is_empty()
                || spec.file.scopes().is_some_and(|scope| scope.common_is_selected()))
    };
    script.commands().iter().enumerate().any(|(index, command)| match command {
        Command::Discard(specs) => specs.iter().any(specific),
        Command::Output(output) if !script.dropped(index) => {
            output.body.iter().any(|item| matches!(item, SecCommand::Input(spec) if specific(spec)))
        }
        Command::Assign(_) | Command::Output(_) | Command::Assert(..) => false,
    })
}

/// One owning input matched by the default selector already fits the single
/// block allocator. Keep it there, including large file-qualified scripts.
pub(crate) fn requires_storage(script: &Sections, files: &[FileRef], resolution: &Resolution) -> bool {
    if class_common(script) {
        return true;
    }
    if !script_commons(script, resolution).is_empty() {
        return true;
    }
    if !selected(script) {
        return false;
    }
    let mut inputs = files.iter().filter(|file| file.symbols.iter().any(|symbol| symbol.is_common()));
    let Some(first) = inputs.next() else {
        return false;
    };
    if inputs.next().is_some() {
        return true;
    }
    match (script.common_place_for(Some(first.origin.source(first.name))), script.common_place()) {
        (Some(Place::Discard), _) => false,
        (Some(Place::Into { rank: actual, .. }), Some(Place::Into { rank: default, .. })) => actual != default,
        _ => true,
    }
}

/// Largest declarations own merged COMMON; equal sizes keep the first input.
/// A later declaration can raise alignment without changing ownership.
pub fn owners(files: &[FileRef], resolution: &Resolution) -> FxHashMap<GlobalId, InputSymbolId> {
    use rayon::prelude::*;
    // Each file's COMMON definitions, found in parallel; merged in file order
    // so the largest, then the first, still owns each name.
    let per_file: Vec<Vec<(GlobalId, InputSymbolId, u64)>> = (files.par_iter().enumerate())
        .map(|(file_index, file)| {
            let mut commons = Vec::new();
            for (local, &id) in resolution.file_globals[file_index].iter().enumerate() {
                let symbol = &file.symbols[file.first_global + local];
                if symbol.st_shndx != SHN_COMMON
                    || !matches!(resolution.globals[id.index()].def, Definition::Common { .. })
                {
                    continue;
                }
                let at = InputSymbolId::new(
                    FileId::from_usize_unchecked(file_index),
                    SymbolId::from_usize_unchecked(file.first_global + local),
                );
                commons.push((id, at, symbol.st_size));
            }
            commons
        })
        .collect();
    let mut found = FxHashMap::<GlobalId, (InputSymbolId, u64)>::default();
    for (id, at, size) in per_file.into_iter().flatten() {
        found
            .entry(id)
            .and_modify(|owner| {
                if size > owner.1 {
                    *owner = (at, size);
                }
            })
            .or_insert((at, size));
    }
    found.into_iter().map(|(id, (file, _))| (id, file)).collect()
}

/// Find self-read COMMON definitions with indexed name probes.
fn script_commons(script: &Sections, resolution: &Resolution) -> Vec<(GlobalId, Definition)> {
    if !resolution.original_script_defs.values().any(|def| matches!(def, Definition::Common { .. })) {
        return Vec::new();
    }
    script
        .effective_assignments()
        .filter_map(|assignment| {
            let id = resolution.lookup_idx(assignment.name.as_bytes())?;
            let definition = *resolution.original_script_defs.get(&id)?;
            (matches!(definition, Definition::Common { .. }) && assignment.expr.reads_value(&assignment.name))
                .then_some((id, definition))
        })
        .collect()
}

/// Materialize selected COMMON and original storage read by script self assignments.
pub(crate) fn materialize<'link>(
    storage: &'link LinkStorage,
    script: Option<&Sections>,
    files: &mut Vec<FileRef<'link>>,
    resolution: &mut Resolution<'link>,
    discarded: &mut Vec<Option<Vec<bool>>>,
    sort: SortCommon,
) -> Result<Vec<usize>> {
    let Some(script) = script.filter(|_| resolution.has_common) else {
        return Ok(Vec::new());
    };
    let originals = script_commons(script, resolution);
    if originals.is_empty() && !selected(script) {
        return Ok(Vec::new());
    }
    for &(id, definition) in &originals {
        resolution.globals[id.index()].def = definition;
    }
    let result = materialize_owned(storage, script, files, resolution, discarded, sort);
    for (id, _) in originals {
        let original = std::mem::replace(&mut resolution.globals[id.index()].def, Definition::LinkerDefined);
        resolution.original_script_defs.insert(id, original);
    }
    result
}

fn materialize_owned<'link>(
    storage: &'link LinkStorage,
    script: &Sections,
    files: &mut Vec<FileRef<'link>>,
    resolution: &mut Resolution<'link>,
    discarded: &mut Vec<Option<Vec<bool>>>,
    sort: SortCommon,
) -> Result<Vec<usize>> {
    let owners = owners(files, resolution);
    if owners.is_empty() {
        return Ok(Vec::new());
    }
    let mut groups: Vec<Vec<GlobalId>> = vec![Vec::new(); files.len()];
    for (index, global) in resolution.globals.iter().enumerate() {
        if matches!(global.def, Definition::Common { .. }) {
            let id = GlobalId::from_usize_unchecked(index);
            let owner = owners
                .get(&id)
                .ok_or_else(|| bald_error::implementation::missing("allocated COMMON has no owning input"))?;
            groups[owner.file.index()].push(id);
        }
    }
    let mut added = Vec::new();
    for (owner_index, mut ids) in groups.into_iter().enumerate() {
        if ids.is_empty() {
            continue;
        }
        ids.sort_by_key(|id| owners[id].sym.index());
        match sort {
            SortCommon::None => {}
            SortCommon::Ascending => ids.sort_by_key(|id| match resolution.globals[id.index()].def {
                Definition::Common { align, .. } => align,
                Definition::Section(_)
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => unreachable!(),
            }),
            SortCommon::Descending => ids.sort_by_key(|id| {
                std::cmp::Reverse(match resolution.globals[id.index()].def {
                    Definition::Common { align, .. } => align,
                    Definition::Section(_)
                    | Definition::LinkerDefined
                    | Definition::Absolute { .. }
                    | Definition::WeakUndef
                    | Definition::DeferredUndef
                    | Definition::Dynamic { .. }
                    | Definition::DiscardedCommon { .. } => unreachable!(),
                })
            }),
        }
        let block_align = ids
            .iter()
            .map(|id| match resolution.globals[id.index()].def {
                Definition::Common { align, .. } => align,
                Definition::Section(_)
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => unreachable!(),
            })
            .max()
            .unwrap_or(1);
        let source = files[owner_index];
        let file_id = FileId::from_usize_unchecked(files.len());
        if matches!(script.common_place_for(Some(source.origin.source(source.name))), Some(Place::Discard)) {
            return Err(bald_error::implementation::literal("discarded COMMON reached allocation"));
        }
        let mut symbols = vec![Sym::zeroed()];
        let mut strtab = vec![0];
        let mut block_size = 0u64;
        for id in &ids {
            let global = &mut resolution.globals[id.index()];
            let Definition::Common { size, align } = global.def else { unreachable!() };
            let align = align.max(1);
            block_size = block_size
                .checked_add(align - 1)
                .ok_or_else(|| bald_error::implementation::missing("COMMON alignment overflows"))?
                & !(align - 1);
            let name_offset =
                u32::try_from(strtab.len()).map_err(|e| int_context(e, "COMMON symbol names exceed ELF limits"))?;
            strtab.extend_from_slice(global.name());
            strtab.push(0);
            let symbol_index = u32::try_from(symbols.len()).map_err(|e| int_context(e, "too many COMMON symbols"))?;
            symbols.push(Sym {
                st_name: name_offset,
                st_info: (STB_GLOBAL << 4) | STT_OBJECT,
                st_other: global.visibility(),
                st_shndx: 1,
                st_value: block_size,
                st_size: size,
            });
            block_size = block_size
                .checked_add(size)
                .ok_or_else(|| bald_error::implementation::missing("COMMON storage overflows"))?;
            global.def = Definition::Section(InputSymbolId::new(file_id, SymbolId::from_u32(symbol_index)));
        }
        let sections = vec![
            Shdr::zeroed(),
            Shdr {
                sh_name: 1,
                sh_type: SHT_NOBITS,
                sh_flags: SHF_ALLOC | SHF_WRITE,
                sh_size: block_size,
                sh_addralign: block_align.max(1),
                ..Shdr::zeroed()
            },
        ];
        let sections = storage.retain(sections).as_slice();
        let class = storage.retain(sections.iter().map(SectionClass::of).collect::<Vec<_>>()).as_slice();
        // SAFETY: metadata teardown drops owned containers without reading borrowed input.
        let object: FileRef<'link> = unsafe {
            storage.retain_borrowed(ObjectFile {
                cache_record: None,
                common_storage: std::num::NonZeroU32::new(
                    u32::try_from(owner_index).map_err(|e| int_context(e, "COMMON owner exceeds input limits"))? + 1,
                ),
                section_features: Default::default(),
                has_deplibs: false,
                attributes_section: None,
                sections,
                shstrtab: b"\0COMMON\0",
                sec_name_lens: &[],
                sec_class: class,
                symbols: storage.retain(symbols).as_slice(),
                strtab: storage.retain(strtab).as_slice(),
                shndx_ext: &[],
                first_global: 1,
                relas: bald_input_relocations::RelaTables::empty(),
                lazy_relas: &[],
                alloc_rela_count: 0,
                comdat_groups: &[],
                comdat_order: &[],
                gsym_meta: &[],
                copied_bytes: 0,
                merge_bytes: 0,
                versioned_globals: false,
                symbol_features: Default::default(),
                has_merge_symbol: false,
                may_have_link_order: false,
                decompressed: None,
                ..*source
            })
        };
        resolution.file_globals.push(storage.with_arena(|arena| arena.copy_slice(&ids)));
        files.push(object);
        discarded.push(None);
        added.push(owner_index);
    }
    Ok(added)
}

/// COMMON remains a writable input for ONLY_IF tests even when its symbols
/// lose to strong definitions. Each input's file selector still applies;
/// section flag filters see GNU's zero COMMON flags.
pub fn constrained_inputs(script: &Sections, files: &[FileRef], live: Option<&Resolution>) -> Vec<(bool, Vec<u32>)> {
    if live.is_some_and(|resolution| !resolution.has_common) {
        return Vec::new();
    }
    let live_files = live.map(|resolution| {
        let mut mask = vec![false; files.len()];
        for owner in owners(files, resolution).into_values() {
            mask[owner.file.index()] = true;
        }
        mask
    });
    let mut met = Vec::new();
    for (_, file) in files.iter().enumerate().filter(|(index, file)| {
        live_files.as_ref().map_or_else(|| file.symbols.iter().any(|symbol| symbol.is_common()), |mask| mask[*index])
    }) {
        let mut descriptions = Vec::new();
        for (index, command) in script.commands().iter().enumerate() {
            match command {
                Command::Discard(specs) if specs.iter().any(|spec| spec.common && spec.matches_common_file(file.origin.source(file.name))) => break,
                Command::Output(output) if output.body.iter().any(|item| matches!(item, SecCommand::Input(spec) if spec.common && spec.matches_common_file(file.origin.source(file.name)) && spec.matches_flags(0))) => {
                    if output.only_if_write.is_none() { break; }
                    descriptions.push(index as u32);
                }
                Command::Assign(_) | Command::Output(_) | Command::Discard(_) | Command::Assert(..) => {},
            }
        }
        if !descriptions.is_empty() {
            met.push((true, descriptions));
        }
    }
    met
}

/// Ordinary and thread-local COMMONs, in global-id order. Small namespaces
/// retain the serial single-pass partition; large ones scan over the pool.
pub fn definitions(resolution: &Resolution<'_>) -> (Vec<Common>, Vec<Common>) {
    let mut tls = Vec::new();
    if resolution.globals.len() < 16_384 {
        let ordinary = resolution
            .globals
            .iter()
            .enumerate()
            .filter_map(|(index, global)| {
                let Definition::Common { size, align, .. } = global.def else {
                    return None;
                };
                let common = (GlobalId::from_usize_unchecked(index), size, align);
                if global.tls & bald_resolve_types::TLS_COMMON == 0 {
                    Some(common)
                } else {
                    tls.push(common);
                    None
                }
            })
            .collect();
        return (ordinary, tls);
    }
    use rayon::prelude::*;
    let all: Vec<(GlobalId, u64, u64, bool)> = resolution
        .globals
        .par_iter()
        .enumerate()
        .filter_map(|(index, global)| {
            let Definition::Common { size, align, .. } = global.def else {
                return None;
            };
            Some((GlobalId::from_usize_unchecked(index), size, align, global.tls & bald_resolve_types::TLS_COMMON != 0))
        })
        .collect();
    let mut ordinary = Vec::with_capacity(all.len());
    for (global, size, align, is_tls) in all {
        if is_tls { &mut tls } else { &mut ordinary }.push((global, size, align));
    }
    (ordinary, tls)
}

/// A COMMON definition's id, size and alignment.
pub type Common = (GlobalId, u64, u64);

/// Allocate the default COMMON block; LLD puts it before ordinary BSS inputs.
pub fn allocate_block(
    commons: &[(GlobalId, u64, u64)],
    output: (&mut bald_layout_merge_types::OutputSection, bald_layout_merge_types::OutputSectionId),
    placements: &mut [&mut [bald_layout_placement::Placement]],
    offsets: &mut Vec<(GlobalId, u64)>,
    first: bool,
) {
    use bald_arithmetic::align_up_pow2 as align_up;
    let (output, section) = output;
    let input_align = output.align;
    let input_size = if first { std::mem::take(&mut output.size) } else { 0 };
    for &(global, size, align) in commons {
        output.align = output.align.max(align);
        output.size = align_up(output.size, align);
        offsets.push((global, output.size));
        output.size += size;
    }
    if input_size != 0 {
        let shift = align_up(output.size, input_align);
        output.size = shift + input_size;
        let shift_table = |table: &mut &mut [bald_layout_placement::Placement]| {
            for placement in table.iter_mut().filter(|p| p.out_sec.output_section() == Some(section)) {
                placement.offset += shift;
            }
        };
        if placements.iter().map(|table| table.len()).sum::<usize>() < 16_384 {
            placements.iter_mut().for_each(shift_table);
        } else {
            use rayon::prelude::*;
            placements.par_iter_mut().for_each(shift_table);
        }
    }
}

/// Allocate large commons and any file-selected ordinary COMMON blocks.
pub fn materialize_all<'a>(
    storage: &'a LinkStorage,
    script: Option<&Sections>,
    files: &mut Vec<FileRef<'a>>,
    resolution: &mut Resolution<'a>,
    discarded: &mut Vec<Option<Vec<bool>>>,
    sort: SortCommon,
) -> Result<Vec<usize>> {
    let mut added = large::materialize(storage, files, resolution, discarded)?;
    added.extend(materialize(storage, script, files, resolution, discarded, sort)?);
    Ok(added)
}

pub fn requires_all_storage(script: Option<&Sections>, files: &[FileRef<'_>], resolution: &Resolution<'_>) -> bool {
    files.iter().any(|file| file.section_features.has_large_common())
        || script.is_some_and(|script| requires_storage(script, files, resolution))
}

/// Explicit LLD symbol ranks interleave synthetic common chunks with BSS inputs.
/// This runs only when an ordering file and commons are both present.
#[expect(clippy::too_many_arguments)]
pub fn allocate_ordered(
    commons: &[(GlobalId, u64, u64)],
    output: (&mut bald_layout_merge_types::OutputSection, bald_layout_merge_types::OutputSectionId),
    placements: &mut [&mut [bald_layout_placement::Placement]],
    offsets: &mut Vec<(GlobalId, u64)>,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    wanted: &[Vec<u8>],
    deletions: &bald_layout_placement::Deletions,
) {
    use bald_arithmetic::align_up_pow2 as align_up;
    use bald_input_types::InputSectionId;
    let (output, out) = output;
    let ranks: FxHashMap<&[u8], usize> =
        wanted.iter().enumerate().rev().map(|(i, name)| (name.as_slice(), i)).collect();
    let mut input_ranks: FxHashMap<InputSectionId, usize> = FxHashMap::default();
    for (fi, file) in files.iter().enumerate() {
        for (si, symbol) in file.symbols.iter().enumerate() {
            if let Some(&rank) = ranks.get(file.sym_name(symbol))
                && let Some(section) = file.sym_real_section(si)
            {
                input_ranks
                    .entry(InputSectionId::from_usize_unchecked(fi, section.index()))
                    .and_modify(|old| *old = (*old).min(rank))
                    .or_insert(rank);
            }
        }
    }
    let mut chunks = Vec::new();
    for (ci, &(global, size, align)) in commons.iter().enumerate() {
        let rank = ranks.get(resolution.globals[global.index()].name()).copied().unwrap_or(usize::MAX);
        chunks.push((rank, 0, ci as u64, None, Some(global), size, align));
    }
    for (fi, table) in placements.iter().enumerate() {
        for (si, p) in table.iter().enumerate() {
            if p.out_sec.output_section() != Some(out) {
                continue;
            }
            let id = InputSectionId::from_usize_unchecked(fi, si);
            let (size, align) = files[fi].section_geometry(si);
            chunks.push((
                input_ranks.get(&id).copied().unwrap_or(usize::MAX),
                1,
                p.offset,
                Some(id),
                None,
                size - deletions.total(id),
                align,
            ));
        }
    }
    chunks.sort_by_key(|&(rank, kind, old, id, _, _, _)| (rank, kind, old, id));
    output.size = 0;
    for (_, _, _, section, common, size, align) in chunks {
        output.align = output.align.max(align);
        output.size = align_up(output.size, align);
        if let Some(id) = section {
            placements[id.file().index()][id.section().index()].offset = output.size;
        }
        if let Some(global) = common {
            offsets.push((global, output.size));
        }
        output.size += size;
    }
}
