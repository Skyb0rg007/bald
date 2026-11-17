use anyhow::{Context, Result, bail};
use bald_elf_abi::labels::assembler_local;
use bald_elf_abi::{Rela, Sym};
use bald_elf_ppc32::R_PPC_PLTREL24;
use bald_elf_types::{
    EM_LOONGARCH, EM_PPC, EM_RISCV, EM_SH, R_X86_64_NONE, SHF_ALLOC, SHF_GROUP, SHN_ABS, SHN_LORESERVE, SHN_UNDEF,
    SHN_XINDEX, SHT_GROUP, STB_GLOBAL, STB_WEAK, STT_FILE, STT_OBJECT, STT_SECTION,
};
use bald_error::implementation::integer_context as integer;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, GlobalId, InputSectionId, SectionId};
use bald_layout_bin_types::Bin;
use bald_layout_placement::{DROPPED, MERGE_SEC};
use bald_layout_script_state::ScriptSymbols;
use bald_output_rel_metadata::symbol_bounds::{add_u64, push_name, symbol_index};
use bald_output_rel_metadata::{SymbolOptions, SymbolSection as SecIdx};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::{FxHashMap, FxHashSet};
pub struct GroupPlan {
    pub sig_sym: u32,
    pub flags: u32,
    pub members: Vec<u32>,
    pub rela_members: Vec<usize>,
}
pub struct RelPlan {
    pub n_groups: usize,
    pub n_content: usize,
    pub n_hidden: u32,
    pub shndx_of: Vec<u32>,
    pub syms: Vec<Sym>,
    pub strtab: Vec<u8>,
    pub first_global: u32,
    pub groups: Vec<GroupPlan>,
    pub out_relas: Vec<Vec<Rela>>,
    pub sym_xindex: Option<Vec<u32>>,
    pub tombstones: Vec<(usize, u64, u32, u64)>,
}
impl RelPlan {
    pub fn n_headers(&self) -> usize {
        self.n_content - self.n_hidden as usize
    }
}
#[cfg(target_pointer_width = "64")]
const _: [(); 192] = [(); std::mem::size_of::<RelPlan>()];
pub fn plan<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    bin: &Bin<'link>,
    script_symbols: Option<ScriptSymbols<'_>>,
    (options, alignment_padding, deletions): (
        SymbolOptions<'_>,
        &[bald_elf_partial_align::Padding],
        &bald_layout_placement::Deletions,
    ),
    reuse: Option<&bald_relink_reuse::Session>,
) -> Result<RelPlan> {
    let settings = (options, alignment_padding, deletions);
    if options.lld {
        plan_for::<true>(storage, files, resolution, bin, script_symbols, settings, reuse)
    } else {
        plan_for::<false>(storage, files, resolution, bin, script_symbols, settings, reuse)
    }
}
fn plan_for<'link, const LLD: bool>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    bin: &Bin<'link>,
    script_symbols: Option<ScriptSymbols<'_>>,
    (options, alignment_padding, deletions): (
        SymbolOptions<'_>,
        &[bald_elf_partial_align::Padding],
        &bald_layout_placement::Deletions,
    ),
    reuse: Option<&bald_relink_reuse::Session>,
) -> Result<RelPlan> {
    let outsecs = &bin.outsecs.secs;
    let placements = &bin.placements;
    bald_output_rel_policy::validate(files, bin, deletions)?;
    let mut surviving_group: Vec<Vec<SectionId>> = Vec::with_capacity(files.len());
    // Record discarded signatures during the group scan, rather than scanning
    // every section header again for each local symbol.
    let mut dead_signatures: Vec<FxHashSet<usize>> = Vec::with_capacity(files.len());
    for (file_index, object) in files.iter().enumerate() {
        let mut groups = Vec::new();
        let mut dead = FxHashSet::default();
        for (section_index, header) in object.sections.iter().enumerate() {
            if header.sh_type != SHT_GROUP {
                continue;
            }
            if options.force_group_allocation {
                dead.insert(header.sh_info as usize);
                continue;
            }
            let group_index =
                SectionId::try_from_usize(section_index).context("input COMDAT group section index exceeds u32")?;
            let content = object.group_content(storage, section_index)?;
            if content.members.iter().any(|&member| {
                placements[file_index].get(member.index()).is_some_and(|placement| placement.out_sec != DROPPED)
            }) {
                groups.push(group_index);
            } else {
                dead.insert(header.sh_info as usize);
            }
        }
        surviving_group.push(groups);
        dead_signatures.push(dead);
    }
    let n_groups = surviving_group.iter().try_fold(0usize, |count, groups| {
        count.checked_add(groups.len()).context("relocatable COMDAT-group count overflows usize")
    })?;
    let n_content = outsecs.len();
    let first_section = n_groups
        .checked_add(1)
        .and_then(|index| u32::try_from(index).ok())
        .context("relocatable output section index exceeds u32")?;
    let _last_section = n_groups
        .checked_add(n_content)
        .and_then(|index| u32::try_from(index).ok())
        .context("relocatable output section index exceeds u32")?;
    let hidden = bald_output_rel_metadata::hidden_sections(bin);
    let shndx_of: Vec<u32> = if !bin.script_aux.order().is_empty() {
        let mut indices = vec![0; n_content];
        let mut next = first_section;
        for section in bin.script_aux.order().iter() {
            if !hidden.get(section.index()).copied().unwrap_or(false) {
                indices[section.index()] = next;
                next += 1;
            }
        }
        indices
    } else if hidden.is_empty() {
        (0..n_content).map(|index| first_section + index as u32).collect()
    } else {
        let mut next = first_section;
        (0..n_content)
            .map(|index| {
                if hidden.get(index).copied().unwrap_or(false) {
                    0
                } else {
                    let section = next;
                    next = next.saturating_add(1);
                    section
                }
            })
            .collect()
    };
    let n_headers = if hidden.is_empty() && bin.script_aux.order().is_empty() {
        n_content
    } else {
        shndx_of.iter().filter(|index| **index != 0).count()
    };
    let section_symbol = |output_section: u32| -> Result<u32> {
        if hidden.is_empty() && bin.script_aux.order().is_empty() {
            return output_section.checked_add(1).context("relocatable section-symbol index exceeds u32");
        }
        shndx_of
            .get(output_section as usize)
            .and_then(|index| index.checked_sub(n_groups as u32))
            .filter(|index| *index != 0)
            .context("relocation refers to a hidden output section")
    };
    let symbol_capacity =
        (n_headers + 1).checked_next_power_of_two().context("relocatable section-symbol capacity exceeds usize")?;
    let mut syms: Vec<Sym> = Vec::with_capacity(symbol_capacity);
    syms.push(bytemuck::Zeroable::zeroed());
    let mut sym_sec: Vec<SecIdx> = Vec::with_capacity(symbol_capacity);
    sym_sec.push(SecIdx::Reserved(SHN_UNDEF));
    let mut strtab: Vec<u8> = vec![0];
    for shndx in first_section..first_section + n_headers as u32 {
        sym_sec.push(SecIdx::Real(shndx));
        syms.push(Sym {
            st_name: 0,
            st_info: STT_SECTION, // STB_LOCAL << 4 | STT_SECTION
            st_other: 0,
            st_shndx: 0, // resolved below
            st_value: 0,
            st_size: 0,
        });
    }
    let retained_names = options.retain.map(|names| names.iter().map(Vec::as_slice).collect::<FxHashSet<_>>());
    let mut survivors = bald_comdat_twins::placed::Survivors::default();
    let mut local_map: Vec<Vec<u32>> = Vec::with_capacity(files.len());
    let mut name_counts: FxHashMap<&[u8], u32> = FxHashMap::default();
    for (fi, obj) in files.iter().enumerate() {
        let mut referenced = (options.discard_locals || options.discard_temps || options.retain.is_some())
            .then(|| bald_output_rel_metadata::referenced_locals(obj, placements[fi]))
            .transpose()?;
        if let Some(bits) = referenced.as_mut() {
            for group in &surviving_group[fi] {
                let signature = obj.sections[group.index()].sh_info as usize;
                if signature < obj.first_global {
                    bits[signature / 64] |= 1u64 << (signature % 64);
                }
            }
        }
        let mut file_name_needed = !LLD
            && !options.discard_locals
            && !obj.symbols.iter().take(obj.first_global).any(|sym| sym.sym_type() == STT_FILE);
        let mut map = vec![0u32; obj.first_global];
        for (i, sym) in obj.symbols.iter().take(obj.first_global).enumerate() {
            let ty = sym.sym_type();
            if dead_signatures[fi].contains(&i) {
                continue;
            }
            if ty == STT_SECTION || sym.is_undef() {
                continue; // section refs remap via section_sym at reloc rewrite
            }
            if LLD && bald_output_rel_metadata::merge_temporary(obj, i) {
                if referenced.is_none() {
                    referenced = Some(bald_output_rel_metadata::referenced_locals(obj, placements[fi])?);
                }
                if bald_output_rel_metadata::unreferenced(referenced.as_deref(), i) {
                    continue;
                }
            }
            // Group-local signatures retain only their names.
            let in_group = obj
                .sym_real_section(i)
                .and_then(|section| obj.sections.get(section.index()))
                .is_some_and(|section| section.sh_type == SHT_GROUP);
            if !in_group
                && retained_names.as_ref().is_some_and(|names| !names.contains(obj.sym_name(sym)))
                && bald_output_rel_metadata::unreferenced(referenced.as_deref(), i)
            {
                continue;
            }
            if !in_group
                && (options.discard_locals || (options.discard_temps && assembler_local(obj.sym_name_tail(sym), LLD)))
                && bald_output_rel_metadata::unreferenced(referenced.as_deref(), i)
            {
                continue;
            }
            let (shndx, value) = if sym.is_abs() || in_group {
                (SecIdx::Reserved(SHN_ABS), if in_group { 0 } else { sym.st_value })
            } else {
                let input_section = obj
                    .sym_real_section(i)
                    .with_context(|| format!("{}: local symbol {i} has no input section", obj.name))?;
                let p = placements[fi].get(input_section.index()).with_context(|| {
                    format!("{}: local symbol {i} references missing input section {}", obj.name, input_section.index())
                })?;
                let (output_index, offset) = if p.out_sec == DROPPED {
                    if LLD || !matches!(obj.e_machine, EM_RISCV | EM_LOONGARCH) {
                        continue;
                    }
                    // Only elected duplicates have a surviving twin. GC of
                    // an ordinary section must not borrow a same-name target.
                    let section = &obj.sections[input_section.index()];
                    if section.sh_flags & SHF_GROUP == 0 && !obj.section_name(section).starts_with(b".gnu.linkonce.") {
                        continue;
                    }
                    let Some((section, offset)) = survivors.find(files, placements, fi, input_section) else {
                        continue;
                    };
                    (section as usize, offset)
                } else if p.out_sec == MERGE_SEC {
                    let map = &bin.merge[p.merge_map().index()];
                    (map.outsec.index(), map.map_offset(sym.st_value)?)
                } else {
                    (p.out_sec.output_index(), p.offset)
                };
                (
                    SecIdx::Real(
                        *shndx_of
                            .get(output_index)
                            .with_context(|| format!("{}: missing output section {output_index}", obj.name))?,
                    ),
                    add_u64(
                        offset,
                        if p.out_sec == MERGE_SEC {
                            0
                        } else {
                            deletions
                                .remap(InputSectionId::from_usize_unchecked(fi, input_section.index()), sym.st_value)
                        },
                        "local symbol value",
                    )?,
                )
            };
            if file_name_needed {
                let (path, member) = obj.origin.file_names(obj.name);
                let name = member.unwrap_or(path);
                let name = name.rsplit('/').next().unwrap_or(name);
                syms.push(Sym {
                    st_name: push_name(&mut strtab, name.as_bytes())?,
                    st_info: STT_FILE,
                    st_other: 0,
                    st_shndx: 0,
                    st_value: 0,
                    st_size: 0,
                });
                sym_sec.push(SecIdx::Reserved(SHN_ABS));
                file_name_needed = false;
            }
            map[i] = symbol_index(syms.len())?;
            sym_sec.push(shndx);
            let name = obj.sym_name(sym);
            let numbered;
            let name = if options.unique_locals && ty != STT_FILE {
                let count = name_counts.entry(name).or_insert(0);
                numbered = [name, format!(".{count:x}").as_bytes()].concat();
                *count += 1;
                &numbered[..]
            } else {
                name
            };
            syms.push(Sym {
                st_name: push_name(&mut strtab, name)?,
                st_info: sym.st_info,
                st_other: sym.st_other,
                st_shndx: 0, // resolved below
                st_value: value,
                st_size: sym.st_size,
            });
        }
        local_map.push(map);
    }
    let mut first_global = symbol_index(syms.len())?;
    let mut global_map = Vec::with_capacity(resolution.globals.len());
    if LLD {
        global_map.resize(resolution.globals.len(), 0);
    }
    let tls_bytes = if bin.tls_common_sec.is_some() {
        bin.common_offsets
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
    } else {
        0
    };
    let common_offsets: FxHashMap<_, _> = bin.common_offsets.iter().copied().collect();
    let large_commons = bald_layout_common_storage::large::ids(files, resolution);
    let omitted = bald_output_rel_metadata::omitted_globals(files, resolution, bin)?;
    let needed = if LLD && options.gc_sections {
        bald_output_rel_metadata::needed_globals(files, resolution, bin, deletions)?
    } else {
        Vec::new()
    };
    let retained = bald_output_rel_policy::retained_globals(
        files,
        resolution,
        bin,
        deletions,
        retained_names.as_ref(),
        &surviving_group,
    )?;
    let mut object_references = vec![false; resolution.globals.len()];
    // Command-line -u roots select members but do not strengthen weak ELF declarations.
    let mut input_bindings = Vec::new();
    if !LLD
        && resolution.globals.iter().any(|global| {
            global.strong_ref() == Some(bald_resolve_types::StrongReference::Forced)
                && matches!(
                    global.def,
                    Definition::WeakUndef
                        | Definition::DeferredUndef
                        | Definition::Dynamic { source: bald_resolve_types::DynamicSource::UNRESOLVED, .. }
                )
        })
    {
        input_bindings.resize(resolution.globals.len(), 0);
        for (fi, obj) in files.iter().enumerate() {
            for (si, symbol) in obj.symbols.iter().enumerate().skip(obj.first_global) {
                if symbol.is_undef() {
                    let binding = &mut input_bindings[resolution.file_globals[fi][si - obj.first_global].index()];
                    if symbol.binding() != STB_WEAK || *binding == 0 {
                        *binding = symbol.binding();
                    }
                }
            }
        }
    }
    // LLD inserts globals as input symbol tables are read. Resolution IDs may
    // have been assigned in parallel, so they are not an output ordering.
    // Reuse the existing input scan and the not-yet-assigned output map.
    let mut input_order = Vec::new();
    if LLD {
        input_order.reserve(resolution.globals.len());
        for (fi, obj) in files.iter().enumerate() {
            for (si, symbol) in obj.symbols.iter().enumerate().skip(obj.first_global) {
                let index = resolution.file_globals[fi][si - obj.first_global].index();
                if global_map[index] == 0 {
                    global_map[index] = u32::MAX;
                    input_order.push(index);
                }
                // Only unresolved globals consult these reference bits below.
                // Defined inputs need no name decoding for this retention rule.
                if symbol.is_undef()
                    || matches!(
                        resolution.globals[index].def,
                        Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { .. }
                    ) && (resolution.globals[index].name() != obj.sym_name(symbol)
                        || resolution.globals[index].lost_copy != bald_resolve_types::LostCopy::None)
                {
                    object_references[index] = true;
                }
            }
        }
        if input_order.len() != resolution.globals.len() {
            input_order.extend((0..resolution.globals.len()).filter(|&index| global_map[index] == 0));
        }
    }
    let mut script_locals = false;
    let count = if LLD { input_order.len() } else { resolution.globals.len() };
    #[expect(
        clippy::needless_range_loop,
        reason = "GNU uses the index directly without allocating LLD's input-order vector"
    )]
    for position in 0..count {
        let index = if LLD { input_order[position] } else { position };
        let g = &resolution.globals[index];
        if !LLD
            && g.lost_copy == bald_resolve_types::LostCopy::Strong
            && !matches!(g.def, Definition::Section(_) | Definition::Absolute { .. })
            && g.strong_ref().is_none()
            || retained.get(index) == Some(&false)
            || omitted[index]
                && !(g.lost_copy != bald_resolve_types::LostCopy::None
                    && (LLD || g.lost_copy == bald_resolve_types::LostCopy::Weak))
            || (LLD && !object_references[index] || needed.get(index) == Some(&false))
                && matches!(g.def, Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { .. })
        {
            if LLD {
                global_map[index] = 0;
            } else {
                global_map.push(0);
            }
            continue;
        }
        let unresolved_binding = || {
            input_bindings
                .get(index)
                .filter(|&&binding| {
                    binding != 0
                        && g.strong_ref() == Some(bald_resolve_types::StrongReference::Forced)
                        && g.lost_copy == bald_resolve_types::LostCopy::None
                })
                .copied()
                .unwrap_or_else(|| g.unresolved_binding())
        };
        let (st_info, st_other, shndx, value, size) = match g.def {
            Definition::DiscardedCommon { .. } => {
                if LLD {
                    global_map[index] = 0;
                } else {
                    global_map.push(0);
                }
                continue;
            }
            Definition::Section(r) => {
                let obj = files.get(r.file.index()).context("global definition references a missing input file")?;
                let sym = obj.symbols.get(r.sym.index()).with_context(|| {
                    format!("{}: global definition references missing symbol {}", obj.name, r.sym.index())
                })?;
                if sym.is_abs() {
                    (
                        g.defined_info(sym.st_info),
                        (sym.st_other & !0x3) | g.visibility(),
                        SecIdx::Reserved(SHN_ABS),
                        sym.st_value,
                        sym.st_size,
                    )
                } else {
                    let input_section = obj.sym_real_section(r.sym.index()).with_context(|| {
                        format!("{}: global symbol {} has no input section", obj.name, r.sym.index())
                    })?;
                    let p = placements
                        .get(r.file.index())
                        .and_then(|object_placements| object_placements.get(input_section.index()))
                        .with_context(|| {
                            format!(
                                "{}: global symbol {} references missing input section {}",
                                obj.name,
                                r.sym.index(),
                                input_section.index()
                            )
                        })?;
                    if p.out_sec == DROPPED {
                        // GC removes the definition, including its debug references.
                        if LLD || options.gc_sections {
                            if LLD {
                                global_map[index] = 0;
                            } else {
                                global_map.push(0);
                            }
                            continue;
                        }
                        (g.defined_info(sym.st_info), g.visibility(), SecIdx::Reserved(SHN_UNDEF), 0, 0)
                    } else {
                        let (output_index, mapped_value) = if p.out_sec == MERGE_SEC {
                            let map = &bin.merge[p.merge_map().index()];
                            (map.outsec.index(), map.map_offset(sym.st_value)?)
                        } else {
                            (
                                p.out_sec.output_index(),
                                add_u64(
                                    p.offset,
                                    deletions.remap(InputSectionId::new(r.file, input_section), sym.st_value),
                                    "global symbol value",
                                )?,
                            )
                        };
                        (
                            g.defined_info(sym.st_info),
                            (sym.st_other & !0x3) | g.visibility(),
                            SecIdx::Real(
                                *shndx_of
                                    .get(output_index)
                                    .with_context(|| format!("{}: missing output section {output_index}", obj.name))?,
                            ),
                            mapped_value,
                            sym.st_size,
                        )
                    }
                }
            }
            Definition::Common { .. } => bald_output_rel_metadata::common_symbol(
                g,
                bin,
                &shndx_of,
                common_offsets.get(&GlobalId::from_usize_unchecked(index)).copied(),
                tls_bytes,
                options.common_type,
                large_commons.contains(&GlobalId::from_usize_unchecked(index)),
            )?,
            Definition::Absolute { value, size, sym_type, .. } => {
                ((STB_GLOBAL << 4) | sym_type, g.visibility(), SecIdx::Reserved(SHN_ABS), value, size)
            }
            Definition::WeakUndef => {
                ((unresolved_binding() << 4) | g.unresolved_type(), g.visibility(), SecIdx::Reserved(SHN_UNDEF), 0, 0)
            }
            Definition::Dynamic { source, weak, sym_type, .. } => {
                let bind = if source == bald_resolve_types::DynamicSource::UNRESOLVED
                    && g.strong_ref() == Some(bald_resolve_types::StrongReference::Forced)
                {
                    unresolved_binding()
                } else if g.lost_copy == bald_resolve_types::LostCopy::Unique {
                    bald_elf_types::STB_GNU_UNIQUE
                } else if weak {
                    STB_WEAK
                } else {
                    STB_GLOBAL
                };
                ((bind << 4) | sym_type, g.visibility(), SecIdx::Reserved(SHN_UNDEF), 0, 0)
            }
            // Script assignment: preserve typed phase offsets and frontend metadata.
            Definition::LinkerDefined
                if let Some(symbols) = script_symbols
                    && let Some(&value) = symbols.values.get(g.name()) =>
            {
                let (record, localized) = bald_output_rel_metadata::script::symbol(
                    bald_output_rel_metadata::script::Inputs {
                        files,
                        resolution,
                        outputs: outsecs,
                        indices: &shndx_of,
                        symbols,
                        options,
                    },
                    GlobalId::from_usize_unchecked(index),
                    value,
                )?;
                script_locals |= localized;
                record
            }
            // A `--defsym` alias of a COMMON `-d` placed shares its slot.
            Definition::LinkerDefined
                if let Some(section) = bin.common_sec
                    && !resolution.linker_aliases.is_empty()
                    && let Some(offset) =
                        resolution.aliased_common(g.name()).and_then(|target| common_offsets.get(&target)) =>
            {
                let shndx = SecIdx::Real(shndx_of[section.index()]);
                let info = (STB_GLOBAL << 4) | STT_OBJECT;
                (info, g.visibility(), shndx, *offset, 0)
            }
            Definition::LinkerDefined
                if let Some(visibility) = options.constructor_bounds
                    && let Some(record) =
                        bald_output_rel_metadata::constructor_symbol(g, bin, &shndx_of, visibility) =>
            {
                record
            }
            // Left for the final link to define: keep how it was referenced.
            Definition::LinkerDefined | Definition::DeferredUndef => {
                ((unresolved_binding() << 4) | g.unresolved_type(), g.visibility(), SecIdx::Reserved(SHN_UNDEF), 0, 0)
            }
        };
        // Preserve the alias's own binding and size through partial links.
        let (st_info, size) = if resolution.is_defsym_alias(GlobalId::from_usize_unchecked(index)) {
            ((STB_GLOBAL << 4) | (st_info & 0xf), 0)
        } else {
            (st_info, size)
        };
        let output_index = symbol_index(syms.len())?;
        if LLD {
            global_map[index] = output_index;
        } else {
            global_map.push(output_index);
        }
        sym_sec.push(shndx);
        let st_other = st_other | if g.variant_cc { 0x80 } else { 0 };
        syms.push(Sym {
            st_name: push_name(&mut strtab, g.name())?,
            st_info,
            st_other,
            st_shndx: 0, // resolved below
            st_value: value,
            st_size: size,
        });
    }
    if script_locals || !resolution.rejected_symbols.is_empty() {
        let start = first_global as usize;
        let locals: Vec<_> = (start..syms.len()).filter(|&i| syms[i].binding() == bald_elf_types::STB_LOCAL).collect();
        if !locals.is_empty() {
            let order: Vec<_> = locals
                .iter()
                .copied()
                .chain((start..syms.len()).filter(|&i| syms[i].binding() != bald_elf_types::STB_LOCAL))
                .collect();
            let old_syms = syms[start..].to_vec();
            let old_sections = sym_sec[start..].to_vec();
            let mut remap = vec![0; syms.len()];
            for (offset, old) in order.into_iter().enumerate() {
                syms[start + offset] = old_syms[old - start];
                sym_sec[start + offset] = old_sections[old - start];
                remap[old] = symbol_index(start + offset)?;
            }
            for id in &mut global_map {
                if *id as usize >= start {
                    *id = remap[*id as usize];
                }
            }
            first_global = symbol_index(start + locals.len())?;
        }
    }
    bald_output_rel_metadata::registers::preserve(
        files,
        resolution,
        &mut syms,
        &mut sym_sec,
        &mut strtab,
        &mut global_map,
    )?;
    // --- Group records: signature symbol + member header indices. The
    // members' relocation sections join their group (a later link that
    // discards a duplicate group must discard those too); their header
    // indices are assigned below once the rela tables exist.
    let mut groups: Vec<GroupPlan> = Vec::new();
    for (fi, obj) in files.iter().enumerate() {
        let object_groups = surviving_group.get(fi).context("relocatable group plan is missing an input file")?;
        for &gsec in object_groups {
            let content = obj.group_content(storage, gsec.index())?;
            let mut members = Vec::new();
            let mut rela_members = Vec::new();
            let mut seen = FxHashSet::default();
            for &m in content.members {
                let p = placements[fi]
                    .get(m.index())
                    .with_context(|| format!("{}: COMDAT group references missing section {}", obj.name, m.index()))?;
                if p.out_sec == DROPPED {
                    continue;
                }
                let output_index = p.out_sec.output_index();
                let member = *shndx_of
                    .get(output_index)
                    .with_context(|| format!("{}: COMDAT group references output section {output_index}", obj.name))?;
                if members.len() < 8 {
                    if members.contains(&member) {
                        continue;
                    }
                } else {
                    if seen.is_empty() {
                        seen.extend(members.iter().copied());
                    }
                    if !seen.insert(member) {
                        continue;
                    }
                }
                members.push(member);
                rela_members.push(output_index);
            }
            bald_output_rel_policy::dedup_group_members(&mut members);
            bald_output_rel_policy::dedup_group_members(&mut rela_members);
            let group_header = obj
                .sections
                .get(gsec.index())
                .with_context(|| format!("{}: missing COMDAT group section {}", obj.name, gsec.index()))?;
            let si = group_header.sh_info as usize;
            let sig_sym = if obj.symbols.get(si).is_some_and(|s| s.sym_type() == STT_SECTION) {
                let section = obj.sym_real_section(si).context("group signature has no input section")?;
                let placement = placements[fi]
                    .get(section.index())
                    .context("group signature references a missing input section")?;
                let output = placement.out_sec.output_section().context("group signature section was discarded")?;
                section_symbol(output.index() as u32)?
            } else if si >= obj.first_global {
                let global = resolution
                    .file_globals
                    .get(fi)
                    .and_then(|globals| globals.get(si - obj.first_global))
                    .with_context(|| format!("{}: COMDAT group references missing global symbol {si}", obj.name))?;
                *global_map
                    .get(global.index())
                    .with_context(|| format!("{}: COMDAT group has unmapped global symbol {si}", obj.name))?
            } else {
                let signature = local_map
                    .get(fi)
                    .and_then(|symbols| symbols.get(si))
                    .copied()
                    .with_context(|| format!("{}: COMDAT group references missing local symbol {si}", obj.name))?;
                if signature == 0 {
                    bail!("{}: COMDAT group signature symbol {si} was discarded", obj.name);
                }
                if obj.sym_real_section(si).is_some_and(|s| obj.sections[s.index()].sh_type == SHT_GROUP) {
                    sym_sec[signature as usize] = SecIdx::Real(symbol_index(groups.len() + 1)?);
                }
                signature
            };
            groups.push(GroupPlan { sig_sym, flags: content.flags, members, rela_members });
        }
    }
    // Every symbol exists, so the encoding is decidable. A real index at or
    // past SHN_LORESERVE becomes SHN_XINDEX with the true value in the
    // parallel .symtab_shndx table; reserved values are written as they are.
    let needs_xindex = sym_sec.iter().any(|s| matches!(s, SecIdx::Real(i) if *i >= SHN_LORESERVE as u32));
    for (sym, sec) in syms.iter_mut().zip(&sym_sec) {
        sym.st_shndx = match *sec {
            SecIdx::Reserved(v) => v,
            SecIdx::Real(i) if i >= SHN_LORESERVE as u32 => SHN_XINDEX,
            SecIdx::Real(i) => {
                u16::try_from(i).map_err(|e| integer(e, "relocatable symbol section index exceeds u16"))?
            }
        };
    }
    // --- Rewrite relocations into per-output-section tables.
    //
    // A reference into a COMDAT copy that lost its election still has a
    // surviving twin, and in a relocatable link that twin is where the
    // reference belongs: the debug info holding it is still in the output,
    // only its target moved. Neutralizing instead is a final link's rule.
    // A group member's twin is the same-named, same-sized member of the
    // kept copy of its own group, as GNU ld picks it; by name alone, a
    // `.debug_macro` import would land in the first file's main unit. Other
    // sections (legacy linkonce) carry their key in their name.
    // Built on the first miss only, since most links discard nothing.
    let mut out_relas: Vec<Vec<Rela>> = vec![Vec::new(); n_content];
    for padding in alignment_padding {
        let placement = bin.placements[padding.input.file().index()][padding.input.section().index()];
        out_relas[placement.out_sec.output_index()].push(Rela {
            r_offset: placement
                .offset
                .checked_sub(padding.bytes)
                .context("partial alignment padding precedes section")?,
            r_info: u64::from(padding.relocation),
            r_addend: i64::try_from(padding.bytes)?,
        });
    }
    let noload: FxHashSet<_> = bin.script_plans.iter().filter(|p| p.noload()).map(|p| p.out_sec).collect();
    let mut tombstones = Vec::new();
    for (fi, obj) in files.iter().enumerate() {
        // A nonzero `R_PPC_PLTREL24` addend is r30's offset into the object's
        // `.got2`, which moves to where that `.got2` lands in the output's,
        // as GNU ld moves it.
        let got2 = (obj.e_machine == EM_PPC)
            .then(|| {
                obj.sections
                    .iter()
                    .position(|section| obj.section_name(section) == b".got2")
                    .and_then(|index| placements[fi].get(index))
                    .filter(|placement| placement.out_sec != DROPPED)
                    .map(|placement| placement.offset)
            })
            .flatten()
            .unwrap_or(0);
        for (shndx, p) in placements[fi].iter().enumerate() {
            if matches!(p.out_sec, DROPPED | MERGE_SEC)
                || p.out_sec.output_section().is_some_and(|s| noload.contains(&s))
            {
                continue;
            }
            // The placement table was checked to match the section table.
            let input_section = &obj.sections[shndx];
            // Offsets in a compressed section are into its decompressed
            // contents (the gABI's rule).
            let (input_size, _) = obj.section_geometry(shndx);
            let input_id = InputSectionId::from_usize_unchecked(fi, shndx);
            for rela in obj.relas_for(shndx)? {
                if deletions.section(input_id).is_some_and(|ranges| ranges.erased(rela.r_offset)) {
                    continue;
                }
                // SH relaxation markers describe boundaries, including the
                // end of a section; they do not name a field to write there.
                let end_marker = obj.e_machine == EM_SH
                    && bald_elf_sh4::relaxation_marker(rela.rtype())
                    && rela.r_offset == input_size;
                if rela.rtype() != R_X86_64_NONE && rela.r_offset >= input_size && !end_marker {
                    bail!(
                        "{}: relocation offset {:#x} is outside section {} of size {:#x}",
                        obj.name,
                        { rela.r_offset },
                        String::from_utf8_lossy(obj.section_name(input_section)),
                        input_size
                    );
                }
                let si = bald_input_types::SymbolId::from_u32(rela.sym()).index();
                // Non-alloc (debug) relocations are exempt from parse-time
                // symbol validation; check here.
                let Some(sym) = obj.symbols.get(si) else {
                    bail!("{}: relocation references bad symbol index {si}", obj.name);
                };
                // `None` neutralizes a reference to discarded code.
                let discarded_local = si != 0
                    && si < obj.first_global
                    && obj
                        .sym_real_section(si)
                        .is_some_and(|section| placements[fi][section.index()].out_sec == DROPPED);
                let discarded_alloc = !LLD && discarded_local && input_section.sh_flags & SHF_ALLOC != 0;
                if !LLD
                    && discarded_local
                    && !bald_output_apply_routing::discarded::gnu_ignored(obj.section_name(input_section))
                {
                    bail!(
                        "{}: symbol `{}` referenced in section `{}` is defined in a discarded section",
                        obj.name,
                        String::from_utf8_lossy(obj.sym_name(sym)),
                        String::from_utf8_lossy(obj.section_name(input_section))
                    );
                }
                let mut mapped_addend = rela.r_addend;
                let target = if discarded_alloc {
                    None
                } else if si == 0 {
                    Some((0, 0))
                } else if si < obj.first_global {
                    if sym.sym_type() == STT_SECTION {
                        // Redirect to the output section's symbol; the input
                        // section's position inside it moves into the addend.
                        let Some(teff) = obj.sym_real_section(si) else {
                            bail!("{}: section symbol with reserved index", obj.name);
                        };
                        let tp = placements[fi].get(teff.index()).with_context(|| {
                            format!("{}: section symbol references missing input section {}", obj.name, teff.index())
                        })?;
                        if tp.out_sec == DROPPED {
                            // Point at the copy that won the election — but
                            // only from a non-allocated section. `.eh_frame`
                            // is allocated and the surviving copy carries its
                            // own FDE, so redirecting there produces two FDEs
                            // for one function and the next link refuses the
                            // image outright ("overlapping FDEs"). Debug
                            // sections are the opposite: their reference is
                            // still in the output and still needs a target.
                            let holder_alloc = input_section.sh_flags & SHF_ALLOC != 0;
                            // Only elected COMDAT/linkonce copies have a survivor;
                            // ordinary discarded sections cannot borrow a same-name target.
                            let twin = obj.sections[teff.index()].sh_flags & SHF_GROUP != 0
                                || obj.section_name(&obj.sections[teff.index()]).starts_with(b".gnu.linkonce.");
                            match (!holder_alloc && !LLD && twin)
                                .then(|| survivors.find(files, placements, fi, teff))
                                .flatten()
                            {
                                Some((out_sec, offset)) => Some((
                                    section_symbol(out_sec)?,
                                    i64::try_from(add_u64(offset, sym.st_value, "COMDAT survivor value")?)
                                        .map_err(|e| integer(e, "COMDAT survivor offset exceeds i64"))?,
                                )),
                                None => None,
                            }
                        } else if tp.out_sec == MERGE_SEC {
                            let map = &bin.merge[tp.merge_map().index()];
                            let offset = sym
                                .st_value
                                .checked_add_signed(rela.r_addend)
                                .context("merged section reference overflows")?;
                            mapped_addend = 0;
                            Some((section_symbol(map.outsec.get())?, i64::try_from(map.map_offset(offset)?)?))
                        } else if let Some(output_section) = tp.out_sec.output_section() {
                            Some((
                                section_symbol(output_section.get())?,
                                i64::try_from(add_u64(tp.offset, sym.st_value, "section-symbol value")?)
                                    .map_err(|e| integer(e, "section-symbol addend exceeds i64"))?,
                            ))
                        } else {
                            Some((0, 0))
                        }
                    } else {
                        let mapped = *local_map
                            .get(fi)
                            .and_then(|symbols| symbols.get(si))
                            .with_context(|| format!("{}: missing local symbol mapping {si}", obj.name))?;
                        // Zero: a local defined in a discarded COMDAT copy.
                        (mapped != 0).then_some((mapped, 0))
                    }
                } else {
                    let gidx = resolution
                        .file_globals
                        .get(fi)
                        .and_then(|globals| globals.get(si - obj.first_global))
                        .with_context(|| format!("{}: missing global symbol mapping {si}", obj.name))?;
                    let mapped = *global_map
                        .get(gidx.index())
                        .with_context(|| format!("{}: unmapped global symbol {si}", obj.name))?;
                    (mapped != 0).then_some((mapped, 0))
                };
                let r_offset = add_u64(p.offset, deletions.remap(input_id, rela.r_offset), "relocation output offset")?;
                let got2 = if rela.rtype() == R_PPC_PLTREL24 && rela.r_addend != 0 {
                    i64::try_from(got2).map_err(|e| integer(e, ".got2 offset exceeds i64"))?
                } else {
                    0
                };
                if target.is_none() && input_section.sh_flags & SHF_ALLOC == 0 {
                    let name = obj.section_name(input_section);
                    let value = u64::from(
                        matches!(name, b".debug_ranges" | b".zdebug_ranges")
                            || LLD && matches!(name, b".debug_loc" | b".zdebug_loc"),
                    );
                    tombstones.push((p.out_sec.output_index(), r_offset, rela.rtype(), value));
                }
                let rela = Rela { r_addend: mapped_addend, ..rela };
                let (source, rewritten_target) = if LLD && target.is_none() {
                    let section_symbol = sym.sym_type() == STT_SECTION;
                    (Rela { r_info: if section_symbol { 0 } else { u64::from(rela.rtype()) }, ..rela }, Some((0, 0)))
                } else {
                    (rela, target)
                };
                let relocation = bald_elf_partial_reuse::rewrite(source, r_offset, rewritten_target, got2, reuse)?;
                out_relas[p.out_sec.output_index()].push(relocation);
            }
        }
    }
    let sym_xindex = needs_xindex.then(|| {
        sym_sec
            .iter()
            .map(|sec| match *sec {
                SecIdx::Real(index) if index >= SHN_LORESERVE as u32 => index,
                SecIdx::Real(_) | SecIdx::Reserved(_) => 0,
            })
            .collect()
    });
    if !alignment_padding.is_empty() {
        for entries in &mut out_relas {
            entries.sort_by_key(|entry| entry.r_offset);
        }
    }
    Ok(RelPlan {
        n_groups,
        n_content,
        n_hidden: u32::try_from(n_content - n_headers).map_err(|e| integer(e, "hidden section count exceeds u32"))?,
        shndx_of,
        syms,
        strtab,
        first_global,
        groups,
        out_relas,
        sym_xindex,
        tombstones,
    })
}
