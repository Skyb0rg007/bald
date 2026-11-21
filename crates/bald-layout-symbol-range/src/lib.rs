use bald_elf_abi::Sym;
use bald_elf_types::{STB_LOCAL, STT_FUNC};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::{FxHashMap, FxHashSet};

/// GNU bases offsets on omitted empty TLS inputs even without a PT_TLS header.
#[cold]
#[inline(never)]
pub fn empty_tls_base(outsecs: &[bald_layout_merge_types::OutputSection]) -> u64 {
    outsecs
        .iter()
        .filter(|s| s.flags & bald_elf_types::SHF_TLS != 0 && (s.inputs.any() || s.inputs.boundary()))
        .min_by_key(|s| (s.script_index().unwrap_or(usize::MAX), s.rank))
        .map_or(0, |s| s.addr)
}

/// Default GNU rank-27/rank-13 cursors and TLS base share one output walk.
pub fn default_statement_metadata(
    outsecs: &[bald_layout_merge_types::OutputSection],
    fallbacks: [u64; 2],
    tls_base: Option<u64>,
) -> ([u64; 2], u64) {
    let mut readonly = [None::<u64>; 2];
    let mut first_tls: Option<&bald_layout_merge_types::OutputSection> = None;
    for section in outsecs {
        if section.flags & (bald_elf_types::SHF_ALLOC | bald_elf_types::SHF_WRITE) == bald_elf_types::SHF_ALLOC
            && section.rank <= 27
            && section.size != 0
        {
            let end = section.addr + section.size;
            readonly[0] = Some(readonly[0].map_or(end, |previous| previous.max(end)));
            if section.rank <= 13 {
                readonly[1] = Some(readonly[1].map_or(end, |previous| previous.max(end)));
            }
        }
        if tls_base.is_none()
            && section.flags & bald_elf_types::SHF_TLS != 0
            && (section.inputs.any() || section.inputs.boundary())
            && first_tls.is_none_or(|previous| {
                (section.script_index().unwrap_or(usize::MAX), section.rank)
                    < (previous.script_index().unwrap_or(usize::MAX), previous.rank)
            })
        {
            first_tls = Some(section);
        }
    }
    (
        [readonly[0].unwrap_or(fallbacks[0]), readonly[1].unwrap_or(fallbacks[1])],
        tls_base.unwrap_or_else(|| first_tls.map_or(0, |section| section.addr)),
    )
}

/// Existing numeric fallback for symbols without typed ownership.
#[inline]
pub fn section_of_value(by_addr: &[(u64, u64, u32)], value: u64) -> Option<u32> {
    let at = by_addr.partition_point(|&(addr, _, _)| addr <= value);
    let below = &by_addr[..at];
    // Inside one, first. Then the one that ENDS here — `_end` is the
    // byte after `.bss` and ld still calls it a `.bss` symbol, even when
    // another (empty) section starts at that address. Only then the one
    // that starts here.
    below
        .iter()
        .rev()
        .find(|&&(addr, end, _)| addr <= value && value < end)
        .or_else(|| below.iter().rev().find(|&&(addr, end, _)| end == value && addr < end))
        .or_else(|| below.iter().rev().find(|&&(addr, _, _)| addr == value))
        .map(|&(_, _, shndx)| shndx)
}

/// Auto-generated start/stop bounds carry section identity in their suffix.
#[inline]
pub fn bound_suffix(name: &[u8]) -> Option<&[u8]> {
    name.strip_prefix(b"__start_").or_else(|| name.strip_prefix(b"__stop_"))
}

#[inline]
pub fn is_local_record(symbol: &Sym, name: &[u8]) -> bool {
    // Cheapest tests first: this runs for every global record of a link.
    let visibility = symbol.st_other & 3;
    visibility == 1
        || visibility == 2
        || ((symbol.st_info >> 4 == STB_LOCAL || (name.len() == 21 && name == b"_GLOBAL_OFFSET_TABLE_"))
            && !symbol.is_undef())
}

/// The default GNU script supplies an absent array at its normal output rank.
pub(crate) fn array_fallback(
    name: &[u8],
    outsecs: &[bald_layout_merge_types::OutputSection],
    image_end: u64,
    data_dot: u64,
) -> u64 {
    let rank = bald_layout_script_order::rank::section_rank(
        name,
        bald_elf_types::SHF_ALLOC
            | bald_elf_types::SHF_WRITE
            | if name == b".tdata" { bald_elf_types::SHF_TLS } else { 0 },
        bald_elf_types::SHT_PROGBITS,
    );
    if matches!(name, b".preinit_array" | b".init_array" | b".fini_array" | b".tdata") {
        return outsecs
            .iter()
            .filter(|s| {
                s.flags & (bald_elf_types::SHF_ALLOC | bald_elf_types::SHF_WRITE)
                    == bald_elf_types::SHF_ALLOC | bald_elf_types::SHF_WRITE
                    && !(s.flags & bald_elf_types::SHF_TLS != 0 && s.is_nobits())
                    && u32::from(s.rank) < rank
            })
            .map(|s| s.addr + s.size)
            .max()
            .unwrap_or(data_dot)
            .max(data_dot);
    }
    outsecs
        .iter()
        .filter(|s| s.flags & bald_elf_types::SHF_ALLOC != 0 && u32::from(s.rank) >= rank)
        .map(|s| s.addr)
        .min()
        .unwrap_or(image_end)
}

/// Resolve an evaluated script owner without recomputing any expressions.
pub fn section_index(
    section: &bald_script_env::SectionRef,
    names: &bald_layout_script_types::SectionNames,
) -> Option<usize> {
    match section {
        bald_script_env::SectionRef::Undefined => None,
        bald_script_env::SectionRef::Name(name) => names.get(name.as_bytes()).map(|id| id.index()),
        bald_script_env::SectionRef::Output(index) => Some(*index as usize),
    }
}

/// GNU aligns its default end symbol even when no BSS bytes are present.
#[inline]
pub fn end_value(value: u64, word: u64, gnu: bool) -> u64 {
    if gnu { value.wrapping_add(word - 1) & !(word - 1) } else { value }
}

/// Alignment outside an output section keeps the preceding section's identity.
#[inline]
pub fn lookup_address(name: &[u8], value: u64, image_end: u64, word: u64, gnu: bool, automatic: bool) -> u64 {
    let end = automatic
        && (matches!(
            name,
            b"_edata" | b"edata" | b"etext" | b"_etext" | b"__etext" | b"_end" | b"end" | b"__exidx_end"
        ) || array_section(name).is_some() && name.ends_with(b"_end"));
    let value = if gnu
        && matches!(
            name,
            b"_end" | b"end" | b"__bss_start" | b"__bss_end__" | b"_bss_end__" | b"__end__" | b"__BSS_END__"
        )
        && value == end_value(image_end, word, gnu)
    {
        image_end
    } else {
        value
    };
    if end { value.saturating_sub(1) } else { value }
}

/// Logical position of a missing read-only default-script description.
pub fn readonly_dot(outsecs: &[bald_layout_merge_types::OutputSection], rank: u16, fallback: u64) -> u64 {
    outsecs
        .iter()
        .filter(|s| {
            s.flags & (bald_elf_types::SHF_ALLOC | bald_elf_types::SHF_WRITE) == bald_elf_types::SHF_ALLOC
                && s.rank <= rank
                && s.size != 0
        })
        .map(|s| s.addr + s.size)
        .max()
        .unwrap_or(fallback)
}

/// Existing section-bound lookup, including GNU's empty exidx statement dot.
pub fn section_bounds(
    outsecs: &[bald_layout_merge_types::OutputSection],
    names: &bald_layout_script_types::SectionNames,
    name: &[u8],
    load: bool,
    empty_exidx: Option<u64>,
) -> (u64, u64) {
    names
        .get(name)
        .map(|id| {
            let section = &outsecs[id.index()];
            if load {
                (section.lma.get(), (section.lma + section.size).get())
            } else {
                (section.addr, section.addr + section.size)
            }
        })
        .unwrap_or_else(|| {
            let value = empty_exidx.filter(|_| name == b".ARM.exidx").unwrap_or(0);
            (value, value)
        })
}
/// Array bounds use the built-in script's logical dot only in GNU mode.
pub fn array_bounds(
    outsecs: &[bald_layout_merge_types::OutputSection],
    names: &bald_layout_script_types::SectionNames,
    name: &[u8],
    base: u64,
    gnu: Option<(u64, u64)>,
) -> (u64, u64) {
    if names.contains_key(name) {
        return section_bounds(outsecs, names, name, false, None);
    }
    let value = gnu.map_or(base, |(end, dot)| array_fallback(name, outsecs, end, dot));
    (value, value)
}
/// LLD's optional section-end symbols retain the identity of their owner.
pub fn lld_end_section(
    name: &[u8],
    outsecs: &[bald_layout_merge_types::OutputSection],
    order: &[bald_layout_merge_types::OutputSectionId],
    indices: &[u32],
) -> Option<u32> {
    let section_name = match name {
        b"__init_array_end" => b".init_array".as_slice(),
        b"__fini_array_end" => b".fini_array".as_slice(),
        b"__preinit_array_end" => b".preinit_array".as_slice(),
        b"_end" | b"end" => {
            return order
                .iter()
                .rev()
                .find(|&&id| {
                    let output = &outsecs[id];
                    output.flags & bald_elf_types::SHF_ALLOC != 0
                        && !(output.flags & bald_elf_types::SHF_TLS != 0 && output.is_nobits())
                })
                .and_then(|id| indices.get(id.index()).copied());
        }
        b"_edata" | b"edata" => {
            return order
                .iter()
                .rev()
                .find(|&&id| outsecs[id].flags & bald_elf_types::SHF_ALLOC != 0 && !outsecs[id].is_nobits())
                .and_then(|id| indices.get(id.index()).copied());
        }
        _ => return None,
    };
    // `indices` is empty when no `.symtab` is written (`-s`): no index then.
    order.iter().find(|&&id| outsecs[id].name.as_ref() == section_name).and_then(|id| indices.get(id.index()).copied())
}

pub fn thumb_aliases(files: &[FileRef], resolution: &Resolution<'_>) -> FxHashSet<GlobalId> {
    let aliases: FxHashMap<_, _> = resolution
        .script_symbols
        .iter()
        .filter(|symbol| symbol.sym_type == STT_FUNC)
        .filter_map(|symbol| symbol.alias.map(|target| (symbol.global, target)))
        .collect();
    let mut state = FxHashMap::default();
    let mut path = Vec::new();
    for &start in aliases.keys() {
        let mut current = start;
        let thumb = loop {
            match state.get(&current) {
                Some(3) => break true,
                Some(_) => break false,
                None => {}
            }
            if let Some(&target) = aliases.get(&current) {
                state.insert(current, 1u8);
                path.push(current);
                current = target;
            } else {
                break match resolution.globals[current.index()].def {
                    Definition::Section(origin) => {
                        let symbol = &files[origin.file.index()].symbols[origin.sym.index()];
                        symbol.sym_type() == STT_FUNC && symbol.st_value & 1 != 0
                    }
                    Definition::Absolute { value, sym_type, .. } => sym_type == STT_FUNC && value & 1 != 0,
                    Definition::LinkerDefined
                    | Definition::Common { .. }
                    | Definition::DiscardedCommon { .. }
                    | Definition::Dynamic { .. }
                    | Definition::WeakUndef
                    | Definition::DeferredUndef => false,
                };
            }
        };
        for global in path.drain(..) {
            state.insert(global, if thumb { 3 } else { 2 });
        }
    }
    state.into_iter().filter_map(|(global, state)| (state == 3).then_some(global)).collect()
}

/// Section identity carried by the standard array bounds.
pub(crate) fn array_section(name: &[u8]) -> Option<&'static [u8]> {
    match name {
        b"__init_array_start" | b"__init_array_end" => Some(b".init_array"),
        b"__fini_array_start" | b"__fini_array_end" => Some(b".fini_array"),
        b"__preinit_array_start" | b"__preinit_array_end" => Some(b".preinit_array"),
        _ => None,
    }
}

/// Header-relative anchors use the first allocated output section even in a gap.
pub fn header_anchor(name: &[u8], lld: bool, names: &bald_layout_script_types::SectionNames) -> bool {
    name == b"__executable_start"
        || lld
            && (name == b"__dso_handle"
                || matches!(name, b"__rela_iplt_start" | b"__rela_iplt_end" | b"__rel_iplt_start" | b"__rel_iplt_end")
                || array_section(name).is_some_and(|section| !names.contains_key(section)))
}

/// Autogenerated anchors' locality, ELF type and visibility are personality rules.
pub fn anchor_metadata(name: &[u8], lld: bool, explicit: bool) -> Option<(u8, u8)> {
    if explicit {
        return None;
    }
    if matches!(name, b"_DYNAMIC" | b"_GLOBAL_OFFSET_TABLE_" | b"_PROCEDURE_LINKAGE_TABLE_") {
        Some((if lld { bald_elf_types::STT_NOTYPE } else { bald_elf_types::STT_OBJECT }, if lld { 2 } else { 0 }))
    } else if array_section(name).is_some()
        || lld
            && matches!(
                name,
                b"__executable_start"
                    | b"__dso_handle"
                    | b"__rela_iplt_start"
                    | b"__rela_iplt_end"
                    | b"__rel_iplt_start"
                    | b"__rel_iplt_end"
            )
    {
        Some((bald_elf_types::STT_NOTYPE, if lld { 2 } else { 0 }))
    } else {
        None
    }
}

/// Empty arrays share one cursor, so their end has no preceding byte to own.
/// Suppress end-name bias only for missing or empty standard array sections.
pub fn array_lookup_name<'a>(name: &'a [u8], sections: &[bald_layout_merge_types::OutputSection]) -> &'a [u8] {
    if name.ends_with(b"_end")
        && array_section(name).is_some_and(|array| {
            sections.iter().find(|section| section.name.as_ref() == array).is_none_or(|section| section.size == 0)
        })
    {
        b""
    } else {
        name
    }
}
