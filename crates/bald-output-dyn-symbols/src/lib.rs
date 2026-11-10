//! Dynamic string and symbol table emission.

use bald_error::implementation::{integer_context as int_context, integer_context_message as int_context_message};
use bald_got_types::GotTarget;
use std::ops::Range;

use anyhow::{Context, Result, bail};
use bald_elf_abi::{Sym, Sym32};
use bald_elf_types::{
    Arch, SHF_ALLOC, SHF_TLS, SHN_ABS, SHN_UNDEF, STB_GLOBAL, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE,
    STT_OBJECT, STT_SECTION, STT_TLS, plain_binding,
};
use bald_error::InternalErrorExt as _;
use bald_input_cache_state as cache;
use bald_input_cache_types::SymbolSlot;
use bald_input_types::{DynamicSymbolId, FileRef, GlobalId, InputSectionId, InputSymbolId, ObjectFile};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_placement::DROPPED;
use bald_layout_placement::Deletions;
use bald_layout_placement::EH_FRAME_SEC;
use bald_layout_placement::MERGE_SEC;
use bald_layout_placement::Placement;
use bald_layout_types::CopyAlias;
use bald_layout_types::CopyRelocation;
use bald_layout_types::DynStringOffset;
use bald_layout_types::GlobalSet;
use bald_layout_types::IpltTable;
use bald_layout_types::PltSlotId;
use bald_resolve_types::{Definition, Resolution, ScriptSection};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

/// The finalized layout facts used while emitting dynamic symbols.
pub struct SymbolLayout<'a, 'link> {
    pub common_sec: Option<OutputSectionId>,
    pub eh_sec: Option<OutputSectionId>,
    pub arch: Arch,
    pub outsecs: &'a [OutputSection],
    pub order: &'a [OutputSectionId],
    pub placements: &'a [&'link mut [Placement]],
    pub merge: &'a [FragMap<'link>],
    pub tls_vaddr: u64,
    pub lld: bool,
    pub shared: bool,
    /// The output is position-independent (`-shared` or `-pie`).
    pub pic: bool,
    pub gnu_unique: bool,
    /// Relaxation's deletions, which move a resolver down its section.
    pub deletions: &'a Deletions,
}

/// Dynamic-table facts needed specifically for `.dynsym` and `.dynstr`.
pub struct DynamicSymbols<'a> {
    pub iplt: &'a IpltTable,
    pub iplt_resolvers: &'a [u64],
    pub interp_sec: Option<OutputSectionId>,
    pub dynstr_sec: OutputSectionId,
    pub dynstr: &'a [u8],
    pub dynsyms: &'a [GlobalId],
    pub sparc_registers: &'a [(DynamicSymbolId, Sym)],
    pub unaligned_base: Option<DynamicSymbolId>,
    pub dynsym_name_offs: &'a [DynStringOffset],
    pub dynsym_undef_overrides: &'a FxHashMap<GlobalId, (u16, u64)>,
    pub copies: &'a [CopyRelocation],
    pub plt_map: &'a FxHashMap<GlobalId, PltSlotId>,
    pub canonical_plts: &'a GlobalSet,
    pub copy_aliases: &'a [CopyAlias],
    pub dynsym_sec: OutputSectionId,
}

/// Where an IFUNC's resolver is: its definition's address in the output,
/// after any relaxation before it in its section.
fn ifunc_resolver(layout: &SymbolLayout<'_, '_>, obj: &ObjectFile, r: InputSymbolId, sym: &Sym) -> u64 {
    let Some(section) = obj.sym_real_section(r.sym.index()) else {
        return 0;
    };
    let value = layout.deletions.remap(InputSectionId::new(r.file, section), sym.st_value);
    layout
        .placements
        .get(r.file.index())
        .and_then(|placements| placements.get(section.index()))
        .filter(|p| p.out_sec.output_section().is_some())
        .map_or(0, |p| layout.outsecs[p.out_sec.output_index()].addr + p.offset + value)
}

pub fn write_symbols<'link>(
    cache_session: cache::CacheRecorder<'_>,
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: SymbolLayout<'_, 'link>,
    dynamic: DynamicSymbols<'_>,
    interp_path: &str,
) -> Result<Vec<Sym>> {
    let script_metadata = bald_script_rejected::metadata::redefined(files, resolution, layout.lld);
    let output_ranges = validate_output_ranges(out.len(), &layout, &dynamic, interp_path.len())?;

    // Output section index (in the section header table) per outsec;
    // SHN_XINDEX past the reserved range, with no table to say more.
    let sec_indices = bald_layout_segments::header_indices(layout.outsecs, layout.order);
    let sec_shndx: Vec<u16> =
        sec_indices.into_iter().map(|index| bald_layout_placement::symbol_section(index).0).collect();
    let common_shndx = layout.common_sec.map(|sec| sec_shndx[sec.index()]).unwrap_or(0);
    // Which allocated output section an address falls in, as ld and lld
    // place a script symbol: inside one first, then the one ending there
    // (`_end` after `.bss`), then one starting there. TLS sections hold
    // offsets, not places.
    let mut by_addr: Vec<(u64, u64, u16)> = (layout.order.iter())
        .map(|&section| (&layout.outsecs[section], sec_shndx[section.index()]))
        .filter(|(o, _)| o.flags & SHF_ALLOC != 0 && o.flags & SHF_TLS == 0)
        .map(|(o, shndx)| (o.addr, o.addr + o.size, shndx))
        .collect();
    let image_end = layout
        .order
        .iter()
        .rev()
        .map(|id| &layout.outsecs[*id])
        .find(|s| s.flags & SHF_ALLOC != 0 && s.flags & SHF_TLS == 0 && s.size != 0)
        .map_or(0, |s| s.addr + s.size);
    by_addr.sort_unstable();
    let section_of_value = |value: u64| -> Option<u16> {
        let below = &by_addr[..by_addr.partition_point(|&(addr, _, _)| addr <= value)];
        (below.iter().rev())
            .find(|&&(addr, end, _)| addr <= value && value < end)
            .or_else(|| (below.iter().rev()).find(|&&(addr, end, _)| end == value && addr < end))
            .or_else(|| below.last().filter(|&&(addr, _, _)| addr == value))
            .map(|&(_, _, shndx)| shndx)
    };
    // COPY relocations are keyed by global, while dynsyms use GNU-hash order.
    // Avoid rescanning all copies for each imported symbol. Reverse insertion
    // retains the first copy's address if a caller supplies a repeated global.
    let copy_addresses: FxHashMap<_, _> = dynamic
        .copies
        .iter()
        .rev()
        .map(|copy| (copy.global, (copy.address, section_of_value(copy.address).unwrap_or(0), copy.weak)))
        .collect();
    // Incremental recording: every dynsym entry defined by a regular object
    // symbol gets an (input sym -> dynsym entry) slot.
    let recording = cache::incremental_enabled(cache_session.read());
    let mut dynsym_slots: Vec<Vec<SymbolSlot<DynamicSymbolId>>> =
        if recording { vec![Vec::new(); files.len()] } else { Vec::new() };
    // Copy aliases sit among the hashed exports, at the indices layout
    // gave them, in ascending order.
    let aliases = dynamic.copy_aliases;
    let first_global = 1 + usize::from(dynamic.unaligned_base.is_some());
    let ordinary = first_global + dynamic.dynsyms.len() + aliases.len();
    let total = ordinary
        .max(dynamic.sparc_registers.last().map_or(0, |(index, _)| index.index() + 1))
        .max(dynamic.unaligned_base.map_or(0, |index| index.index() + 1));
    if dynamic.dynsym_name_offs.len() != dynamic.dynsyms.len()
        || aliases.windows(2).any(|pair| pair[0].index.index() >= pair[1].index.index())
        || aliases.first().is_some_and(|alias| alias.index.index() == 0)
        || aliases.last().is_some_and(|alias| alias.index.index() >= total)
    {
        return Err(bald_error::internal("internal error: dynamic-symbol alias index is out of order"));
    }
    let inspect_ifunc_aliases = layout.lld
        && layout.pic
        && !dynamic.iplt.slots.is_empty()
        && (!resolution.defsym_aliases.is_empty() || !resolution.script_symbols.is_empty());
    // One entry, and the input symbol that defines it when an object does.
    let entry = |gidx: GlobalId, name_off: DynStringOffset| -> Result<(Sym, Option<InputSymbolId>)> {
        validate_name_offset(name_off, dynamic.dynstr.len())?;
        let g = resolution
            .globals
            .get(gidx.index())
            .internal_context("internal error: dynamic symbol references missing global")?;
        // LLD copies an alias's export metadata after choosing the native
        // target's canonical address. An alias-only demand cannot change it.
        let alias_owner = (inspect_ifunc_aliases
            && match g.def {
                Definition::Section(origin) => {
                    files[origin.file.index()].symbols[origin.sym.index()].sym_type() == STT_GNU_IFUNC
                }
                Definition::LinkerDefined => {
                    resolution.script_symbol(gidx).is_some_and(|symbol| symbol.sym_type == STT_GNU_IFUNC)
                }
                Definition::Common { .. }
                | Definition::DiscardedCommon { .. }
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. } => false,
            })
        .then(|| bald_layout_ifunc_aliases::lld::native_owner(files, resolution, gidx))
        .flatten();
        let alias_resolver = alias_owner.map(|owner| {
            !dynamic.iplt.slots.contains_key(&GotTarget::global(owner))
                || exports_ifunc_resolver(
                    &layout,
                    resolution.globals[owner.index()].visibility(),
                    dynamic.iplt.canonical.contains(&GotTarget::global(owner)),
                )
        });
        let script_resolver = ((layout.pic || !layout.lld)
            && (alias_owner.is_some()
                || dynamic.iplt.resolver_words.contains(&GotTarget::global(gidx))
                || matches!(layout.arch, Arch::X86 | Arch::X86_64)
                || !layout.lld && (layout.arch.is_aarch64() || layout.arch.is_riscv()))
            && matches!(g.def, Definition::LinkerDefined)
            && alias_resolver.unwrap_or_else(|| !dynamic.iplt.canonical.contains(&GotTarget::global(gidx))))
        .then(|| {
            dynamic
                .iplt
                .slots
                .get(&GotTarget::global(gidx))
                .and_then(|slot| dynamic.iplt_resolvers.get(slot.index()))
                .copied()
        })
        .flatten();
        let mut defined = None;
        let (mut st_info, shndx, mut size, value) = match g.def {
            Definition::Dynamic { sym_type: resolved_type, size, weak, .. } => {
                let (sym_type, size) =
                    dynamic.dynsym_undef_overrides.get(&gidx).copied().unwrap_or((u16::from(resolved_type), size));
                let sym_type = sym_type as u8;
                let copy = copy_addresses.get(&gidx);
                let plt = dynamic.plt_map.contains_key(&gidx);
                let (shndx, value, size) = match copy {
                    Some(&(address, shndx, _)) => (shndx, address, size),
                    // A canonical PLT address is published only for imports
                    // whose address is taken in a dynamic executable.
                    None if plt && !layout.shared && dynamic.canonical_plts.contains(&gidx) => {
                        (SHN_UNDEF, g.value.resolved_value(), 0)
                    }
                    None => (SHN_UNDEF, 0, 0),
                };
                let weak = if !layout.lld
                    && let Some(&(_, _, weak)) = copy
                {
                    weak
                } else {
                    weak
                };
                let bind = if g.lost_copy == bald_resolve_types::LostCopy::Unique && layout.gnu_unique {
                    bald_elf_types::STB_GNU_UNIQUE
                } else if weak {
                    STB_WEAK
                } else {
                    STB_GLOBAL
                };
                ((bind << 4) | sym_type, shndx, size, value)
            }
            Definition::Section(r) => {
                let file_index = r.file.index();
                let obj = files
                    .get(file_index)
                    .internal_context("internal error: dynamic symbol references missing input file")?;
                let sym = obj
                    .symbols
                    .get(r.sym.index())
                    .internal_context("internal error: dynamic symbol references missing input symbol")?;
                // The size shrinks with the bytes relaxation deleted inside
                // the symbol, as in `.symtab` (GNU ld shrinks both).
                let mut size = sym.st_size;
                let mut shndx = if sym.is_abs() {
                    SHN_ABS
                } else {
                    let section = obj
                        .sym_real_section(r.sym.index())
                        .internal_context("internal error: dynamic symbol definition has no input section")?;
                    size = layout.deletions.remap_size(InputSectionId::new(r.file, section), sym.st_value, sym.st_size);
                    let p = layout
                        .placements
                        .get(file_index)
                        .and_then(|placements| placements.get(section.index()))
                        .internal_context("internal error: dynamic symbol references missing placement")?;
                    if p.out_sec == DROPPED {
                        SHN_ABS
                    } else if p.out_sec == EH_FRAME_SEC {
                        layout
                            .eh_sec
                            .and_then(|section| sec_shndx.get(section.index()).copied())
                            .internal_context("internal error: unwind dynamic symbol has no output section")?
                    } else if p.out_sec == MERGE_SEC {
                        let merge_index = usize::try_from(p.offset)
                            .map_err(|error| int_context(error, "merge-fragment index exceeds address space"))?;
                        let fm = layout
                            .merge
                            .get(merge_index)
                            .internal_context("internal error: dynamic symbol references missing merge fragments")?;
                        *sec_shndx
                            .get(fm.outsec.index())
                            .internal_context("internal error: merge fragments reference missing output section")?
                    } else {
                        *sec_shndx.get(p.out_sec.output_index()).internal_context(
                            "internal error: dynamic symbol placement references missing output section",
                        )?
                    }
                };
                let resolver = (sym.sym_type() == STT_GNU_IFUNC).then(|| ifunc_resolver(&layout, obj, r, sym));
                // Resolver-routed GOT references load their result from an IRELATIVE
                // slot. Export its resolver too, so aliases and other modules
                // obtain the same function address.
                let pic_ifunc = resolver.is_some()
                    && (dynamic.iplt.resolver_words.contains(&GotTarget::global(gidx))
                        || alias_resolver.unwrap_or_else(|| {
                            exports_ifunc_resolver(
                                &layout,
                                g.visibility(),
                                dynamic.iplt.canonical.contains(&GotTarget::global(gidx)),
                            )
                        }));
                let value = if let Some(resolver) = resolver.filter(|_| pic_ifunc) {
                    resolver
                } else if sym.sym_type() == STT_TLS && sym.is_abs() {
                    // LLD preserves absolute TLS values. GNU expresses even
                    // absolute TLS symbols relative to the output TLS segment.
                    g.value.resolved_value().wrapping_sub(if layout.lld { 0 } else { layout.tls_vaddr })
                } else if sym.sym_type() == STT_TLS {
                    // TLS offsets are ELF-width modular differences, including
                    // unusual STT_TLS definitions outside a TLS input section.
                    g.value.resolved_value().wrapping_sub(layout.tls_vaddr)
                } else {
                    g.value.resolved_value()
                };
                let mut info = g.defined_info(plain_binding(sym.st_info, layout.gnu_unique));
                if !layout.lld
                    && let Some(&(kind, original_size)) = dynamic.dynsym_undef_overrides.get(&gidx)
                {
                    info = (info & 0xf0) | kind as u8;
                    if sym.st_size == 0 {
                        size = original_size;
                    }
                }
                // An IFUNC this module binds itself exports the address its
                // own references use — its `.iplt` stub, which another
                // module calls as a function. ELFv1
                // exports the original resolver descriptor: copying an .igot
                // descriptor during eager binding would copy unfilled words.
                if resolver.is_some_and(|resolver| value != resolver) {
                    info = (info & 0xf0) | STT_FUNC;
                    size = 0;
                    shndx = section_of_value(value).unwrap_or(shndx);
                }
                // An alias is its own GLOBAL, zero-sized symbol. Inheriting
                // UNIQUE would coalesce unrelated RTLD_LOCAL plugin groups.
                if resolution.is_defsym_alias(gidx) {
                    size = 0;
                    info = (STB_GLOBAL << 4) | (info & 0xf);
                } else if recording {
                    // Fixed-size aliases must not own their target's repairs.
                    defined = Some(r);
                }
                (info, shndx, size, value)
            }
            Definition::Common { size, .. } => {
                let tls = g.tls & bald_resolve_types::TLS_COMMON != 0;
                let section = if tls {
                    layout
                        .outsecs
                        .iter()
                        .position(|s| {
                            s.flags & bald_elf_types::SHF_TLS != 0
                                && g.value.resolved_value() >= s.addr
                                && g.value.resolved_value() < s.addr + s.size
                        })
                        .map(|i| sec_shndx[i])
                        .unwrap_or(0)
                } else {
                    common_shndx
                };
                (
                    (STB_GLOBAL << 4) | g.common_type(layout.lld),
                    section,
                    size,
                    g.value.resolved_value().wrapping_sub(if tls { layout.tls_vaddr } else { 0 }),
                )
            }
            Definition::LinkerDefined => (
                (resolution
                    .rejected_symbols
                    .get(&gidx)
                    .map_or(STB_GLOBAL, |o| {
                        bald_script_rejected::binding(
                            o,
                            files,
                            g.strong_reference().is_some()
                                || resolution.undefined_assigned.binary_search(&gidx).is_err(),
                        )
                    })
                    << 4)
                    // Deferred aliases keep their target's type, as in .symtab.
                    | if let Some(&(kind, _)) = script_metadata.as_deref().and_then(|metadata| metadata.get(&gidx)) {
                        kind
                    } else if let Some(target) = resolution.aliased_layout_target(g.name)
                    {
                        match resolution.globals[target.index()].def {
                            Definition::Dynamic { sym_type, .. } => sym_type,
                            Definition::Section(_) | Definition::Common { .. } | Definition::LinkerDefined | Definition::Absolute { .. } | Definition::WeakUndef | Definition::DeferredUndef | Definition::DiscardedCommon { .. } => STT_OBJECT,
                        }
                    } else {
                        // A script assignment's, as in .symtab.
                        resolution.script_symbol(gidx).map_or(STT_NOTYPE, |s| {
                            if s.sym_type == STT_GNU_IFUNC && script_resolver.is_none()
                                && dynamic.iplt.slots.contains_key(&GotTarget::global(gidx))
                            {
                                STT_FUNC
                            } else {
                                s.sym_type
                            }
                        })
                    },
                // Only synthesized markers take their section from their
                // spelling. Explicit aliases and script assignments can
                // use a marker-shaped name for an entirely different value.
                match bald_resolve_types::start_stop_suffix(g.name)
                    .filter(|_| resolution.start_stop_defined.contains(&gidx) && !resolution.is_defsym_alias(gidx))
                {
                    Some(suffix) => {
                        let name = resolution.start_stop_section(suffix);
                        layout
                            .outsecs
                            .iter()
                            .position(|section| section.name.as_ref() == name)
                            .map_or(SHN_ABS, |section| sec_shndx[section])
                    }
                    // A script symbol whose value moves with the image (one
                    // assigned in an output section, or from an address)
                    // belongs to the section it falls in, so the loader
                    // relocates it; only a fixed value is absolute.
                    None if resolution.script_symbol(gidx).is_some_and(|s| s.sym_type == STT_GNU_IFUNC)
                        && dynamic.iplt.slots.contains_key(&GotTarget::global(gidx)) =>
                    {
                        section_of_value(script_resolver.unwrap_or_else(|| g.value.resolved_value())).unwrap_or(SHN_ABS)
                    }
                    None if layout.lld
                        && g.name == b"__global_pointer$"
                        && resolution.script_symbol(gidx).is_none() =>
                    {
                        layout
                            .outsecs
                            .iter()
                            .position(|s| s.name.as_ref() == b".sdata")
                            .map_or(1, |index| sec_shndx[index])
                    }
                    None if !layout.lld
                        && g.name == b"__executable_start"
                        && resolution.script_symbol(gidx).is_none()
                        && !resolution.is_defsym_alias(gidx) =>
                    {
                        layout
                            .outsecs
                            .iter()
                            .enumerate()
                            .filter(|&(i, section)| section.flags & SHF_ALLOC != 0 && sec_shndx[i] != 0)
                            .min_by_key(|&(i, _)| sec_shndx[i])
                            .map_or(SHN_ABS, |(i, _)| sec_shndx[i])
                    }
                    None if resolution.undefined_assigned.binary_search(&gidx).is_ok() => SHN_UNDEF,
                    // Layout has evaluated import aliases against COPY/PLT storage.
                    // Its owner supersedes the pre-layout expression classification.
                    None if let Some(&index) =
                        resolution.script_sections.as_deref().and_then(|indices| indices.get(&gidx)) =>
                    {
                        if index == bald_resolve_types::SCRIPT_ABSOLUTE {
                            SHN_ABS
                        } else {
                            sec_shndx.get(index as usize).copied().filter(|&index| index != 0).unwrap_or(SHN_ABS)
                        }
                    }
                    // Placed as in .symtab: absolute, or where ld.lld puts
                    // `f + 1` (in `f`'s section).
                    None if let Some(script) = resolution.script_symbol(gidx)
                        && script.section != ScriptSection::Evaluated =>
                    {
                        match script.section {
                            ScriptSection::RelativeTo(base) => resolution
                                .script_sections
                                .as_deref()
                                .and_then(|sections| sections.get(&gidx))
                                .and_then(|&index| sec_shndx.get(index as usize).copied())
                                .or_else(|| section_of_value(resolution.globals[base.index()].value.resolved_value()))
                                .unwrap_or(SHN_ABS),
                            ScriptSection::Evaluated | ScriptSection::Absolute => SHN_ABS,
                        }
                    }
                    None if resolution.absolute_assigned.binary_search(&gidx).is_ok() => SHN_ABS,
                    None => resolution
                        .script_sections
                        .as_deref()
                        .and_then(|indices| indices.get(&gidx))
                        .and_then(|&index| match index {
                            bald_resolve_types::SCRIPT_ABSOLUTE => Some(SHN_ABS),
                            index => sec_shndx.get(index as usize).copied(),
                        })
                        .filter(|&index| index != 0)
                        .or_else(|| {
                            section_of_value(bald_layout_symbol_range::lookup_address(
                                bald_layout_symbol_range::array_lookup_name(g.name, layout.outsecs),
                                g.value.resolved_value(),
                                image_end,
                                layout.arch.word_size(),
                                !layout.lld,
                                resolution.script_symbol(gidx).is_none(),
                            ))
                        })
                        .unwrap_or(SHN_ABS),
                },
                script_metadata.as_deref().and_then(|metadata| metadata.get(&gidx)).map_or(0, |&(_, size)| size),
                // A thread-local's value is its offset in the TLS segment.
                match resolution.script_symbol(gidx) {
                    Some(script) if script.sym_type == STT_TLS => {
                        g.value.resolved_value().wrapping_sub(layout.tls_vaddr)
                    }
                    _ => script_resolver.unwrap_or_else(|| g.value.resolved_value()),
                },
            ),
            Definition::DiscardedCommon { size } => ((STB_GLOBAL << 4) | STT_OBJECT, SHN_ABS, size, 0),
            Definition::Absolute { value, size, sym_type, .. } => ((STB_GLOBAL << 4) | sym_type, SHN_ABS, size, value),
            Definition::WeakUndef | Definition::DeferredUndef => {
                // Preserve the original GLOBAL binding for a naked strong
                // undefined symbol; genuine weak imports remain WEAK.
                let bind = if g.strong_reference().is_some() { STB_GLOBAL } else { STB_WEAK };
                let sym_type = dynamic
                    .dynsym_undef_overrides
                    .get(&gidx)
                    .map(|metadata| metadata.0 as u8)
                    .unwrap_or_else(|| g.unresolved_type());
                ((bind << 4) | sym_type, SHN_UNDEF, 0, 0)
            }
        };
        if !layout.lld
            && let Some(Definition::Dynamic { sym_type, size: original_size, .. }) =
                resolution.original_script_defs.get(&gidx)
        {
            st_info = (st_info & 0xf0) | sym_type;
            size = *original_size;
        }
        // Resolution already merged declaration visibility at the winner.
        // ppc64 also publishes where the definition's local entry point is.
        let mut st_other = g.visibility();
        if matches!(layout.arch, Arch::Aarch64 | Arch::Aarch64Be | Arch::Riscv64 | Arch::Riscv32) && g.variant_cc {
            st_other |= 0x80;
        }
        if matches!(layout.arch, Arch::Ppc64 | Arch::Ppc64Be)
            && !dynamic.iplt.canonical.contains(&GotTarget::global(gidx))
        {
            st_other |= if let Definition::Section(r) = g.def {
                files[r.file.index()].symbols[r.sym.index()].st_other & 0xe0
            } else {
                dynamic.dynsym_undef_overrides.get(&gidx).map_or(0, |&(attributes, _)| (attributes >> 8) as u8)
            };
        }
        let sym = Sym { st_name: name_off.get(), st_info, st_other, st_shndx: shndx, st_value: value, st_size: size };
        Ok((sym, defined))
    };
    // Fill runs of the table in parallel. The hashed exports are ordered by
    // .gnu.hash bucket, so consecutive entries reach unrelated globals and
    // input symbols: one thread walking half a million of them was a chain
    // of cache misses longer than the rest of the dynamic-section writers.
    const RUN: usize = 4096;
    // .dynsym: null entry, then imports. Canonical-PLT functions are UNDEF
    // with st_value = their PLT entry; COPY symbols are defined at the copy.
    let mut dynsyms: Vec<Sym> = vec![bytemuck::Zeroable::zeroed(); total];
    let runs: Vec<Vec<(InputSymbolId, DynamicSymbolId)>> = dynsyms[first_global..ordinary]
        .par_chunks_mut(RUN)
        .enumerate()
        .map(|(run, chunk)| -> Result<_> {
            let start = first_global + run * RUN;
            let mut alias = aliases.partition_point(|alias| alias.index.index() < start);
            let mut global = start - first_global - alias;
            let mut slots = Vec::new();
            for (index, slot) in (start..).zip(chunk) {
                if let Some(next) = aliases.get(alias).filter(|next| next.index.index() == index) {
                    *slot = alias_symbol(next, &dynamic, &copy_addresses)?;
                    alias += 1;
                    continue;
                }
                let (sym, defined) = entry(dynamic.dynsyms[global], dynamic.dynsym_name_offs[global])?;
                global += 1;
                *slot = sym;
                if recording && let Some(defined) = defined {
                    slots.push((defined, DynamicSymbolId::from_usize_unchecked(index)));
                }
            }
            Ok(slots)
        })
        .collect::<Result<_>>()?;
    for &(index, symbol) in dynamic.sparc_registers {
        dynsyms[index.index()] = symbol;
    }
    if let Some(index) = dynamic.unaligned_base {
        // The .dynsym section symbol is local and precedes every global.
        // Its address plus section-relative addends supplies the load bias
        // without a nameless global that GNU consumers reject.
        dynsyms[index.index()] = Sym {
            st_name: 0,
            st_info: STT_SECTION,
            st_other: 0,
            st_shndx: sec_shndx[dynamic.dynsym_sec.index()],
            st_value: layout.outsecs[dynamic.dynsym_sec].addr,
            st_size: 0,
        };
    }
    if !layout.lld
        && layout.order.len() >= usize::from(bald_elf_types::SHN_LORESERVE)
        && dynsyms.iter().any(|symbol| symbol.st_shndx == bald_elf_types::SHN_XINDEX)
    {
        bail!("GNU dynamic-symbol section index needs an unsupported extended-index table");
    }
    for (defined, index) in runs.into_iter().flatten() {
        dynsym_slots
            .get_mut(defined.file.index())
            .internal_context("internal error: dynamic-symbol cache slot references missing input file")?
            .push(SymbolSlot::new(defined.sym, index));
    }
    let narrowed_dynsyms: Vec<Sym32>;
    let bytes: &[u8] = if layout.arch.is_32bit() {
        narrowed_dynsyms = dynsyms.iter().map(Sym32::try_from).collect::<std::result::Result<_, _>>()?;
        bytemuck::cast_slice(&narrowed_dynsyms)
    } else {
        bytemuck::cast_slice(&dynsyms)
    };
    if !output_ranges.dynsym.is_empty() && bytes.len() != output_ranges.dynsym.len() {
        return Err(bald_error::internal("internal error: dynamic-symbol table size changed during emission"));
    }
    if let Some(range) = output_ranges.interp {
        out[range].copy_from_slice(interp_path.as_bytes());
    }
    if !output_ranges.dynstr.is_empty() {
        par_copy(&mut out[output_ranges.dynstr], dynamic.dynstr);
    }
    if !output_ranges.dynsym.is_empty() {
        par_copy(&mut out[output_ranges.dynsym.clone()], bytes);
    }
    if recording && !output_ranges.dynsym.is_empty() {
        cache::record_dynsym_base(cache_session, output_ranges.dynsym_offset);
        for (i, slots) in dynsym_slots.into_iter().enumerate() {
            if !slots.is_empty() {
                cache::record_dynsym_slots(cache_session, files[i].cache_record, slots);
            }
        }
    }
    Ok(dynsyms)
}

/// Copy a multi-MiB table (half a million exports' names) on every thread.
fn par_copy(destination: &mut [u8], source: &[u8]) {
    const CHUNK: usize = 1 << 20;
    assert_eq!(destination.len(), source.len());
    (destination.par_chunks_mut(CHUNK)).zip(source.par_chunks(CHUNK)).for_each(|(to, from)| to.copy_from_slice(from));
}

/// A DSO-side alias of a copy-relocated symbol, exported at the copy.
fn alias_symbol(
    alias: &CopyAlias,
    dynamic: &DynamicSymbols<'_>,
    copies: &FxHashMap<GlobalId, (u64, u16, bool)>,
) -> Result<Sym> {
    validate_name_offset(alias.name, dynamic.dynstr.len())?;
    let copy = dynamic
        .copies
        .get(alias.copy.index())
        .internal_context("internal error: dynamic-symbol alias references missing copy")?;
    let (copy_value, shndx, _) = copies[&copy.global];
    Ok(Sym {
        st_name: alias.name.get(),
        st_info: (if alias.weak { STB_WEAK } else { STB_GLOBAL } << 4) | alias.sym_type,
        st_other: 0,
        st_shndx: shndx,
        st_value: copy_value,
        st_size: alias.size,
    })
}

struct SymbolOutputRanges {
    interp: Option<Range<usize>>,
    dynstr: Range<usize>,
    dynsym: Range<usize>,
    dynsym_offset: u64,
}

fn validate_output_ranges(
    output_len: usize,
    layout: &SymbolLayout<'_, '_>,
    dynamic: &DynamicSymbols<'_>,
    interp_len: usize,
) -> Result<SymbolOutputRanges> {
    if dynamic.dynsyms.len() != dynamic.dynsym_name_offs.len() {
        return Err(bald_error::internal("internal error: dynamic symbols and name offsets differ in length"));
    }
    let symbol_count = (1 + usize::from(dynamic.unaligned_base.is_some()))
        .checked_add(dynamic.dynsyms.len())
        .and_then(|count| count.checked_add(dynamic.copy_aliases.len()))
        .context("dynamic-symbol count overflows")?;
    let symbol_count = symbol_count
        .max(dynamic.sparc_registers.last().map_or(0, |(index, _)| index.index() + 1))
        .max(dynamic.unaligned_base.map_or(0, |index| index.index() + 1));
    if symbol_count > u32::MAX as usize {
        bail!("too many dynamic symbols");
    }
    let symbol_size = if layout.arch.is_32bit() { std::mem::size_of::<Sym32>() } else { std::mem::size_of::<Sym>() };
    let dynsym_len = symbol_count.checked_mul(symbol_size).context("dynamic-symbol table size overflows")?;
    let interp = dynamic
        .interp_sec
        .map(|section| {
            let required = interp_len.checked_add(1).context("dynamic interpreter path is too long")?;
            validate_payload_range(output_len, layout.outsecs, section, required, ".interp")?;
            validate_payload_range(output_len, layout.outsecs, section, interp_len, ".interp")
        })
        .transpose()?;
    let dynsym_section = layout
        .outsecs
        .get(dynamic.dynsym_sec.index())
        .internal_context("internal error: missing .dynsym output section")?;
    Ok(SymbolOutputRanges {
        interp,
        dynstr: validate_payload_range(
            output_len,
            layout.outsecs,
            dynamic.dynstr_sec,
            dynamic.dynstr.len(),
            ".dynstr",
        )?,
        dynsym: validate_payload_range(output_len, layout.outsecs, dynamic.dynsym_sec, dynsym_len, ".dynsym")?,
        dynsym_offset: dynsym_section.offset.get(),
    })
}

fn validate_payload_range(
    output_len: usize,
    outsecs: &[OutputSection],
    section: OutputSectionId,
    payload_len: usize,
    name: &str,
) -> Result<Range<usize>> {
    let output_section = outsecs
        .get(section.index())
        .with_internal_context(|| format!("internal error: missing {name} output section"))?;
    if output_section.is_nobits() {
        return Ok(0..0);
    }
    let payload_len_u64 = u64::try_from(payload_len).map_err(|e| int_context(e, "output payload is too large"))?;
    if payload_len_u64 > output_section.size {
        return Err(bald_error::internal(format!("internal error: {name} payload exceeds its output section")));
    }
    let start = usize::try_from(output_section.offset).map_err(|conversion_error| {
        int_context_message(conversion_error, format!("{name} offset exceeds address space"))
    })?;
    let end = start.checked_add(payload_len).with_context(|| format!("{name} output range overflows"))?;
    if end > output_len {
        return Err(bald_error::internal(format!("internal error: {name} extends past the output image")));
    }
    Ok(start..end)
}

fn exports_ifunc_resolver(layout: &SymbolLayout<'_, '_>, visibility: u8, canonical: bool) -> bool {
    layout.arch == Arch::X86_64 && !canonical
        || !layout.lld && layout.shared && visibility == 3
        || layout.arch == Arch::Ppc64V1
        || (!layout.lld || !canonical)
            && (layout.pic || (layout.arch.is_aarch64() || layout.arch.is_riscv()) && !canonical)
            && (matches!(layout.arch, Arch::X86 | Arch::X86_64)
                || layout.arch.is_arm()
                || layout.arch.is_ppc64()
                || layout.arch.is_aarch64()
                || layout.arch.is_riscv())
}

fn validate_name_offset(offset: DynStringOffset, dynstr_len: usize) -> Result<()> {
    if offset.index() >= dynstr_len {
        return Err(bald_error::internal("internal error: dynamic-symbol name extends past .dynstr"));
    }
    Ok(())
}

/// This arm owns generated bytes; ordinary input-only .interp contents stay intact.
pub fn write_static_interpreter(out: &mut [u8], section: &OutputSection, path: &str) -> Result<()> {
    let required =
        path.len().checked_add(1).ok_or_else(|| bald_error::implementation::missing("interpreter path is too long"))?;
    if required as u64 > section.size {
        return Err(bald_error::implementation::missing("interpreter path exceeds its output section"));
    }
    let start = usize::try_from(section.offset.get()).map_err(|error| {
        bald_error::implementation::integer_context(error, "interpreter output offset exceeds usize")
    })?;
    let end = start
        .checked_add(required)
        .ok_or_else(|| bald_error::implementation::missing("interpreter output range overflows"))?;
    let bytes = out
        .get_mut(start..end)
        .ok_or_else(|| bald_error::implementation::missing("interpreter payload exceeds output"))?;
    bytes[..path.len()].copy_from_slice(path.as_bytes());
    bytes[path.len()] = 0;
    Ok(())
}
