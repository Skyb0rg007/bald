use bald_elf_abi::Sym;
use bald_elf_types::STB_LOCAL;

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
pub fn is_local_record(symbol: &Sym, name: &[u8], localize_hidden: bool) -> bool {
    // Cheapest tests first: this runs for every global record of a link.
    let visibility = symbol.st_other & 3;
    (localize_hidden && (visibility == 1 || visibility == 2))
        || ((symbol.st_info >> 4 == STB_LOCAL || (name.len() == 21 && name == b"_GLOBAL_OFFSET_TABLE_"))
            && !symbol.is_undef())
}

/// The default GNU script supplies an absent array at its normal output rank.
pub fn array_fallback(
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
pub fn lookup_address(name: &[u8], value: u64, image_end: u64, word: u64, gnu: bool) -> u64 {
    if gnu
        && matches!(
            name,
            b"_end" | b"end" | b"__bss_start" | b"__bss_end__" | b"_bss_end__" | b"__end__" | b"__BSS_END__"
        )
        && value == end_value(image_end, word, gnu)
    {
        image_end
    } else {
        value
    }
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
