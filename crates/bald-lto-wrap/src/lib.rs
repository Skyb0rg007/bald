//! `--wrap` for references the LTO plugin bound to a definition in the same
//! object.
//!
//! The ordinary `--wrap` rewrite applies to undefined references only, as in
//! GNU ld. Full LTO merges a wrapped function's callers into the module that
//! defines it, so a call that crossed objects before LTO comes back as a
//! relocation against a symbol its own object defines, and stays unwrapped.
//! lld redirects every reference at the symbol table, so its output still
//! calls `__wrap_`; LLVMgold keeps such calls intact for this purpose (the
//! host reports the names through get_wrap_symbols, which stops inlining).
//! This module does the redirection on the compiled object: each relocation
//! against a defined wrapped symbol is pointed at a new undefined
//! `__wrap_` symbol, and the definition itself keeps its name.
//!
//! It also restores the strong binding of references the IR made strongly
//! (`strengthen_references`).

const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const SHT_SYMTAB_SHNDX: u32 = 18;
const EM_MIPS: u16 = 8;

/// Byte order and class of the object being rewritten.
#[derive(Clone, Copy)]
struct Layout {
    big: bool,
    wide: bool,
}

impl Layout {
    fn get(self, data: &[u8], offset: usize, size: usize) -> Option<u64> {
        let bytes = data.get(offset..offset.checked_add(size)?)?;
        let mut value = 0u64;
        for index in 0..size {
            let byte = if self.big { bytes[index] } else { bytes[size - 1 - index] };
            value = value << 8 | u64::from(byte);
        }
        Some(value)
    }

    fn put(self, data: &mut [u8], offset: usize, size: usize, value: u64) {
        for index in 0..size {
            let shift = if self.big { size - 1 - index } else { index } * 8;
            data[offset + index] = (value >> shift) as u8;
        }
    }

    /// The natural word: 8 bytes for ELF64, 4 for ELF32.
    fn word(self) -> usize {
        if self.wide { 8 } else { 4 }
    }
}

struct Section {
    kind: u32,
    offset: usize,
    size: usize,
    link: usize,
    info: usize,
}

/// Field offsets of a section header: (offset, size, link, info).
fn header_fields(layout: Layout) -> [usize; 4] {
    if layout.wide { [24, 32, 40, 44] } else { [16, 20, 24, 28] }
}

/// An object's section headers, as read by `read_sections`.
struct Table {
    layout: Layout,
    section_offset: usize,
    entry_size: usize,
    count: usize,
    sections: Vec<Section>,
}

/// Read the section headers of the ELF object `data`. `None` for anything
/// else, and for MIPS64, which packs relocation info differently.
fn read_sections(data: &[u8]) -> Option<Table> {
    if data.get(..4)? != b"\x7fELF" {
        return None;
    }
    let layout = Layout { wide: *data.get(4)? == 2, big: *data.get(5)? == 2 };
    // MIPS64 packs relocation info differently; leave it alone.
    if layout.get(data, 18, 2)? == u64::from(EM_MIPS) {
        return None;
    }
    let word = layout.word();
    let (shoff_at, shentsize_at) = if layout.wide { (0x28, 0x3a) } else { (0x20, 0x2e) };
    let section_offset = usize::try_from(layout.get(data, shoff_at, word)?).ok()?;
    let entry_size = layout.get(data, shentsize_at, 2)? as usize;
    let mut count = layout.get(data, shentsize_at + 2, 2)? as usize;
    if count == 0 {
        // Extended numbering keeps the count in section 0's size.
        count = usize::try_from(layout.get(data, section_offset + header_fields(layout)[1], word)?).ok()?;
    }
    let [offset_field, size_field, link_field, info_field] = header_fields(layout);
    let mut sections = Vec::with_capacity(count);
    for index in 0..count {
        let header = section_offset.checked_add(index.checked_mul(entry_size)?)?;
        sections.push(Section {
            kind: layout.get(data, header + 4, 4)? as u32,
            offset: usize::try_from(layout.get(data, header + offset_field, word)?).ok()?,
            size: usize::try_from(layout.get(data, header + size_field, word)?).ok()?,
            link: layout.get(data, header + link_field, 4)? as usize,
            info: layout.get(data, header + info_field, 4)? as usize,
        });
    }
    Some(Table { layout, section_offset, entry_size, count, sections })
}

/// Rewrite `data` so that its weak undefined symbols that `strong` names are
/// strong: the IR referenced them strongly, and GNU ld and lld keep that
/// binding when code generation merges it with a weak declaration. Returns
/// `None` when there is nothing to change or the object is not one this
/// understands.
pub fn strengthen_references(data: &[u8], strong: impl Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
    const STB_WEAK: u8 = 2;
    let Table { layout, sections, .. } = read_sections(data)?;
    let symtab = sections.iter().find(|s| s.kind == SHT_SYMTAB)?;
    let strtab = sections.get(symtab.link)?;
    let strings = data.get(strtab.offset..strtab.offset.checked_add(strtab.size)?)?;
    let (symbol_size, info_at, shndx_at) = if layout.wide { (24, 4, 6) } else { (16, 12, 14) };
    let mut out: Option<Vec<u8>> = None;
    for index in symtab.info..symtab.size / symbol_size {
        let symbol = symtab.offset.checked_add(index * symbol_size)?;
        let info = *data.get(symbol + info_at)?;
        if info >> 4 != STB_WEAK || layout.get(data, symbol + shndx_at, 2)? != 0 {
            continue;
        }
        let name = strings.get(layout.get(data, symbol, 4)? as usize..)?;
        if strong(&name[..memchr::memchr(0, name)?]) {
            out.get_or_insert_with(|| data.to_vec())[symbol + info_at] = 0x10 | (info & 15);
        }
    }
    out
}

/// A prevailing IR definition has already beaten these native copies at the
/// original inputs' resolution positions. Generated sections can stay last.
pub fn suppress_definitions(data: &[u8], losing: impl Fn(&[u8], u8) -> bool) -> Option<Vec<u8>> {
    suppress_definitions_and_groups(data, losing, None::<fn(&[u8]) -> bool>)
}

/// Reuse the definition scan's section table for late COMDAT ownership.
pub fn suppress_definitions_and_groups(
    data: &[u8],
    losing: impl Fn(&[u8], u8) -> bool,
    losing_group: Option<impl Fn(&[u8]) -> bool>,
) -> Option<Vec<u8>> {
    let table = read_sections(data)?;
    let Table { layout, ref sections, .. } = table;
    let symtab = sections.iter().find(|s| s.kind == SHT_SYMTAB)?;
    let strtab = sections.get(symtab.link)?;
    let strings = data.get(strtab.offset..strtab.offset.checked_add(strtab.size)?)?;
    let (size, info_at, shndx_at, value_at) = if layout.wide { (24, 4, 6, 8) } else { (16, 12, 14, 4) };
    let mut out = losing_group
        .and_then(|losing| signature_mask(data, &table, losing))
        .and_then(|mask| discard_groups(data, &mask));
    for index in symtab.info..symtab.size / size {
        let symbol = symtab.offset.checked_add(index * size)?;
        // Keep COMMON declarations so generated COMMON merges size and alignment.
        // A generated strong definition still overrides them during native resolution.
        if matches!(layout.get(data, symbol + shndx_at, 2)?, 0 | 0xfff2) {
            continue;
        }
        let name = strings.get(layout.get(data, symbol, 4)? as usize..)?;
        let name = &name[..memchr::memchr(0, name)?];
        if losing(name, *data.get(symbol + info_at)? >> 4) {
            let bytes = out.get_or_insert_with(|| data.to_vec());
            layout.put(bytes, symbol + shndx_at, 2, 0);
            layout.put(bytes, symbol + value_at, layout.word(), 0);
            layout.put(bytes, symbol + value_at + layout.word(), layout.word(), 0);
        }
    }
    out
}

/// Remove late native groups whose signatures already belong to prevailing IR.
/// Inspect group signatures before reparsing any object or allocating a mask.
pub fn suppress_groups(data: &[u8], losing: impl Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
    if !has_groups(data)? {
        return None;
    }
    let table = read_sections(data)?;
    let mask = signature_mask(data, &table, losing)?;
    discard_groups(data, &mask)
}

// Most unselected members have no groups. Read only section kinds before
// allocating/decoding the full table needed to inspect actual signatures.
fn has_groups(data: &[u8]) -> Option<bool> {
    if data.get(..4)? != b"\x7fELF" {
        return None;
    }
    let layout = Layout { wide: *data.get(4)? == 2, big: *data.get(5)? == 2 };
    let (offset_at, size_at) = if layout.wide { (0x28, 0x3a) } else { (0x20, 0x2e) };
    let offset = usize::try_from(layout.get(data, offset_at, layout.word())?).ok()?;
    let size = layout.get(data, size_at, 2)? as usize;
    let mut count = layout.get(data, size_at + 2, 2)? as usize;
    if count == 0 {
        count =
            usize::try_from(layout.get(data, offset.checked_add(header_fields(layout)[1])?, layout.word())?).ok()?;
    }
    for index in 0..count {
        let kind_at = offset.checked_add(index.checked_mul(size)?)?.checked_add(4)?;
        let bytes = data.get(kind_at..kind_at.checked_add(4)?)?.try_into().ok()?;
        let kind = if layout.big { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) };
        if kind == 17 {
            return Some(true);
        }
    }
    Some(false)
}

fn signature_mask(data: &[u8], table: &Table, losing: impl Fn(&[u8]) -> bool) -> Option<Vec<bool>> {
    let Table { layout, sections, .. } = table;
    let mut discarded = None;
    for group in sections.iter().filter(|section| section.kind == 17 && section.size >= 4) {
        if layout.get(data, group.offset, 4)? & 1 == 0 {
            continue;
        }
        let symbols = sections.get(group.link)?;
        let strings = sections.get(symbols.link)?;
        let size = if layout.wide { 24 } else { 16 };
        let symbol = symbols.offset.checked_add(group.info.checked_mul(size)?)?;
        let name_offset = layout.get(data, symbol, 4)? as usize;
        let names = data.get(strings.offset..strings.offset.checked_add(strings.size)?)?;
        let name = names.get(name_offset..)?;
        let name = &name[..memchr::memchr(0, name)?];
        if !losing(name) {
            continue;
        }
        let mask = discarded.get_or_insert_with(|| vec![false; sections.len()]);
        let members = data.get(group.offset + 4..group.offset.checked_add(group.size)?)?;
        for member in members.as_chunks::<4>().0 {
            *mask.get_mut(layout.get(member, 0, 4)? as usize)? = true;
        }
    }
    discarded
}

/// Preserve pre-LTO COMDAT losses when generated objects follow native ones.
/// Excluded members retain their relocation/symbol provenance but cannot claim
/// the signature ahead of the winning generated group.
pub fn discard_groups(data: &[u8], discarded: &[bool]) -> Option<Vec<u8>> {
    let Table { layout, section_offset, entry_size, sections, .. } = read_sections(data)?;
    // Link-order metadata belongs to its anchor even when the producer put it
    // outside the COMDAT group. Follow reverse edges so chained associations
    // are discarded in linear time, independently of section-header order.
    let mut edges = Vec::new();
    for (index, section) in sections.iter().enumerate() {
        let header = section_offset.checked_add(index.checked_mul(entry_size)?)?;
        if layout.get(data, header + 8, layout.word())? & 0x80 != 0 && section.link < sections.len() {
            edges.push((section.link, index));
        }
    }
    let discarded = if edges.is_empty() {
        std::borrow::Cow::Borrowed(discarded)
    } else {
        let mut discarded = discarded.to_vec();
        discarded.resize(sections.len(), false);
        let mut dependents = vec![Vec::new(); sections.len()];
        for (anchor, dependent) in edges {
            dependents[anchor].push(dependent);
        }
        let mut pending: Vec<_> = discarded.iter().enumerate().filter_map(|(i, &lost)| lost.then_some(i)).collect();
        while let Some(anchor) = pending.pop() {
            for &dependent in &dependents[anchor] {
                if !discarded[dependent] {
                    discarded[dependent] = true;
                    pending.push(dependent);
                }
            }
        }
        std::borrow::Cow::Owned(discarded)
    };
    let mut out = data.to_vec();
    for (index, section) in sections.iter().enumerate() {
        let header = section_offset.checked_add(index.checked_mul(entry_size)?)?;
        if discarded.get(index).copied().unwrap_or(false) {
            let flags = layout.get(data, header + 8, layout.word())?;
            // This association was valid before COMDAT selection. Remove it
            // from the suppressed member rather than presenting an invalid
            // link-order edge to the native classifier after reparsing.
            layout.put(&mut out, header + 8, layout.word(), (flags & !0x80) | 0x8000_0000);
        }
        if section.kind == 17 && section.size >= 4 {
            let members = data.get(section.offset + 4..section.offset + section.size)?;
            let lost = members.as_chunks::<4>().0.iter().any(|member| {
                let index = layout.get(member, 0, 4).unwrap() as usize;
                discarded.get(index).copied().unwrap_or(false)
            });
            if lost {
                layout.put(&mut out, section.offset, 4, 0);
            }
        }
    }
    // Excluded definitions must not keep a GNU-unique or strong binding alive
    // after their winning IR group has been optimized away.
    for (table_index, table) in sections.iter().enumerate().filter(|(_, s)| s.kind == SHT_SYMTAB) {
        let (size, shndx_at, value_at) = if layout.wide { (24, 6, 8) } else { (16, 14, 4) };
        let extended = sections.iter().find(|section| section.kind == SHT_SYMTAB_SHNDX && section.link == table_index);
        for index in table.info..table.size / size {
            let symbol = table.offset.checked_add(index.checked_mul(size)?)?;
            let mut section = layout.get(data, symbol + shndx_at, 2)?;
            if section == 0xffff {
                section = layout.get(data, extended?.offset.checked_add(index.checked_mul(4)?)?, 4)?;
            }
            if discarded.get(section as usize).copied().unwrap_or(false) {
                layout.put(&mut out, symbol + shndx_at, 2, 0);
                layout.put(&mut out, symbol + value_at, layout.word(), 0);
                layout.put(&mut out, symbol + value_at + layout.word(), layout.word(), 0);
            }
        }
    }

    Some(out)
}

/// Preserve visibility constraints from eliminated IR symbols. Copies bytes
/// only when a global's visibility actually changes, retaining ABI-specific
/// bits in st_other and supporting both ELF classes and byte orders.
pub fn constrain_visibility(data: &[u8], visibility: impl Fn(&[u8], u8) -> u8) -> Option<Vec<u8>> {
    let Table { layout, sections, .. } = read_sections(data)?;
    let symtab = sections.iter().find(|s| s.kind == SHT_SYMTAB)?;
    let strtab = sections.get(symtab.link)?;
    let strings = data.get(strtab.offset..strtab.offset.checked_add(strtab.size)?)?;
    let (symbol_size, other_at) = if layout.wide { (24, 5) } else { (16, 13) };
    let mut out: Option<Vec<u8>> = None;
    for index in symtab.info..symtab.size / symbol_size {
        let symbol = symtab.offset.checked_add(index * symbol_size)?;
        let other = *data.get(symbol + other_at)?;
        let name = strings.get(layout.get(data, symbol, 4)? as usize..)?;
        let name = &name[..memchr::memchr(0, name)?];
        let merged = (other & !3) | visibility(name, other & 3);
        if merged != other {
            out.get_or_insert_with(|| data.to_vec())[symbol + other_at] = merged;
        }
    }
    out
}

/// Rewrite `data` so that its relocations against a defined symbol named in
/// `wrap` refer to `__wrap_<name>` instead. Returns `None` when there is
/// nothing to redirect or the object is not one this understands.
pub fn redirect_wrapped_references(data: &[u8], wrap: &[String]) -> Option<Vec<u8>> {
    if wrap.is_empty() {
        return None;
    }
    let Table { layout, section_offset, entry_size, count, sections } = read_sections(data)?;
    let word = layout.word();
    let shoff_at = if layout.wide { 0x28 } else { 0x20 };
    let [offset_field, size_field, ..] = header_fields(layout);
    let symtab_index = sections.iter().position(|s| s.kind == SHT_SYMTAB)?;
    let symtab = &sections[symtab_index];
    let strtab = sections.get(symtab.link)?;
    let symbol_size = if layout.wide { 24 } else { 16 };
    let shndx_at = if layout.wide { 6 } else { 14 };
    let symbol_count = symtab.size / symbol_size;
    let strings = data.get(strtab.offset..strtab.offset.checked_add(strtab.size)?)?;

    // Defined globals with a wrapped name, and the index each new
    // `__wrap_` symbol will take.
    let mut redirect = std::collections::HashMap::new();
    let mut names = Vec::new();
    for index in symtab.info..symbol_count {
        let symbol = symtab.offset + index * symbol_size;
        if layout.get(data, symbol + shndx_at, 2)? == 0 {
            continue;
        }
        let name_offset = layout.get(data, symbol, 4)? as usize;
        let name = strings.get(name_offset..)?;
        let name = &name[..memchr::memchr(0, name)?];
        if wrap.iter().any(|wrapped| wrapped.as_bytes() == name) {
            redirect.insert(index as u64, (symbol_count + names.len()) as u64);
            names.push([b"__wrap_".as_slice(), name].concat());
        } else if let Some(base) = name.strip_prefix(b"__real_")
            && wrap.iter().any(|wrapped| wrapped.as_bytes() == base)
        {
            redirect.insert(index as u64, (symbol_count + names.len()) as u64);
            names.push(base.to_vec());
        }
    }
    if redirect.is_empty() {
        return None;
    }

    let mut out = data.to_vec();
    let mut redirected = false;
    for section in &sections {
        if !matches!(section.kind, SHT_REL | SHT_RELA) || section.link != symtab_index {
            continue;
        }
        let entry = word * if section.kind == SHT_RELA { 3 } else { 2 };
        for start in (section.offset..section.offset + section.size).step_by(entry) {
            if start + entry > out.len() {
                return None;
            }
            let info = layout.get(&out, start + word, word)?;
            let (symbol, kind) = if layout.wide { (info >> 32, info & 0xffff_ffff) } else { (info >> 8, info & 0xff) };
            if let Some(&replacement) = redirect.get(&symbol) {
                let info = if layout.wide { replacement << 32 | kind } else { replacement << 8 | kind };
                layout.put(&mut out, start + word, word, info);
                redirected = true;
            }
        }
    }
    if !redirected {
        return None;
    }

    // Move the grown tables to the end of the file, followed by a section
    // header table that points at them. The old copies become dead bytes.
    let align = |out: &mut Vec<u8>| out.resize(out.len().next_multiple_of(8), 0);
    let mut grown_strings = strings.to_vec();
    let mut symbols = data.get(symtab.offset..symtab.offset + symbol_count * symbol_size)?.to_vec();
    for name in &names {
        let mut symbol = vec![0u8; symbol_size];
        layout.put(&mut symbol, 0, 4, grown_strings.len() as u64);
        // STB_GLOBAL, STT_NOTYPE; undefined.
        symbol[if layout.wide { 4 } else { 12 }] = 0x10;
        symbols.extend_from_slice(&symbol);
        grown_strings.extend_from_slice(name);
        grown_strings.push(0);
    }
    let mut moved = vec![(symtab_index, symbols), (symtab.link, grown_strings)];
    if let Some(index) = sections.iter().position(|s| s.kind == SHT_SYMTAB_SHNDX && s.link == symtab_index) {
        let table = &sections[index];
        let mut indices = data.get(table.offset..table.offset + symbol_count * 4)?.to_vec();
        indices.resize(indices.len() + names.len() * 4, 0);
        moved.push((index, indices));
    }
    let mut headers = data.get(section_offset..section_offset + count * entry_size)?.to_vec();
    for (index, bytes) in moved {
        align(&mut out);
        let header = index * entry_size;
        layout.put(&mut headers, header + offset_field, word, out.len() as u64);
        layout.put(&mut headers, header + size_field, word, bytes.len() as u64);
        out.extend_from_slice(&bytes);
    }
    align(&mut out);
    let new_section_offset = out.len() as u64;
    out.extend_from_slice(&headers);
    layout.put(&mut out, shoff_at, word, new_section_offset);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{Layout, constrain_visibility, has_groups, redirect_wrapped_references, strengthen_references};

    const LE64: Layout = Layout { big: false, wide: true };

    #[test]
    fn group_probe_handles_both_classes_byte_orders_and_extended_counts() {
        for wide in [false, true] {
            for big in [false, true] {
                for extended in [false, true] {
                    let layout = Layout { big, wide };
                    let size = if wide { 64 } else { 40 };
                    let (offset_at, size_at, count_at) = if wide { (0x28, 0x3a, 0x3c) } else { (0x20, 0x2e, 0x30) };
                    let mut bytes = vec![0; 64 + 2 * size];
                    bytes[..4].copy_from_slice(b"\x7fELF");
                    bytes[4] = if wide { 2 } else { 1 };
                    bytes[5] = if big { 2 } else { 1 };
                    layout.put(&mut bytes, offset_at, layout.word(), 64);
                    layout.put(&mut bytes, size_at, 2, size as u64);
                    if extended {
                        let count_field = if wide { 32 } else { 20 };
                        layout.put(&mut bytes, 64 + count_field, layout.word(), 2);
                    } else {
                        layout.put(&mut bytes, count_at, 2, 2);
                    }
                    assert_eq!(has_groups(&bytes), Some(false));
                    layout.put(&mut bytes, 64 + size + 4, 4, 17);
                    assert_eq!(has_groups(&bytes), Some(true));
                    bytes.truncate(64 + size + 6);
                    assert_eq!(has_groups(&bytes), None);
                }
            }
        }
        assert_eq!(has_groups(b"not ELF"), None);
    }

    /// An ELF64 object whose one relocation targets the global `f` it defines.
    fn object() -> Vec<u8> {
        let strings = b"\0f\0".to_vec();
        let mut symbols = vec![0u8; 48];
        LE64.put(&mut symbols, 24, 4, 1);
        symbols[24 + 4] = 0x12; // STB_GLOBAL, STT_FUNC
        LE64.put(&mut symbols, 24 + 6, 2, 1);
        let mut rela = vec![0u8; 24];
        LE64.put(&mut rela, 8, 8, 1 << 32 | 4);
        let mut data = vec![0u8; 64];
        data[..6].copy_from_slice(b"\x7fELF\x02\x01");
        let place = |data: &mut Vec<u8>, bytes: &[u8]| {
            let offset = data.len();
            data.extend_from_slice(bytes);
            offset
        };
        let string_offset = place(&mut data, &strings);
        let symbol_offset = place(&mut data, &symbols);
        let rela_offset = place(&mut data, &rela);
        let header_offset = data.len();
        data.resize(header_offset + 4 * 64, 0);
        // (type, offset, size, link, info)
        let sections = [
            (3, string_offset, strings.len(), 0, 0),
            (2, symbol_offset, symbols.len(), 1, 1),
            (4, rela_offset, rela.len(), 2, 0),
        ];
        for (index, (kind, offset, size, link, info)) in sections.into_iter().enumerate() {
            let header = header_offset + (index + 1) * 64;
            LE64.put(&mut data, header + 4, 4, kind);
            LE64.put(&mut data, header + 24, 8, offset as u64);
            LE64.put(&mut data, header + 32, 8, size as u64);
            LE64.put(&mut data, header + 40, 4, link);
            LE64.put(&mut data, header + 44, 4, info);
        }
        LE64.put(&mut data, 0x28, 8, header_offset as u64);
        LE64.put(&mut data, 0x3a, 2, 64);
        LE64.put(&mut data, 0x3c, 2, 4);
        data
    }

    fn section(data: &[u8], index: usize) -> (usize, usize) {
        let header = LE64.get(data, 0x28, 8).unwrap() as usize + index * 64;
        (LE64.get(data, header + 24, 8).unwrap() as usize, LE64.get(data, header + 32, 8).unwrap() as usize)
    }

    #[test]
    fn redirects_relocations_against_a_defined_wrapped_symbol() {
        let original = object();
        assert!(redirect_wrapped_references(&original, &["g".to_string()]).is_none());
        let data = redirect_wrapped_references(&original, &["f".to_string()]).unwrap();
        let (strings, _) = section(&data, 1);
        let (symbols, symbols_size) = section(&data, 2);
        let (rela, _) = section(&data, 3);
        assert_eq!(symbols_size, 72);
        assert_eq!(LE64.get(&data, rela + 8, 8).unwrap(), 2 << 32 | 4);
        let name = LE64.get(&data, symbols + 48, 4).unwrap() as usize;
        assert_eq!(&data[strings + name..strings + name + 8], b"__wrap_f");
        assert_eq!(LE64.get(&data, symbols + 48 + 6, 2).unwrap(), 0);
        // The definition keeps its name.
        assert_eq!(LE64.get(&data, symbols + 24, 4).unwrap(), 1);
    }

    #[test]
    fn strengthens_named_weak_undefined_symbols() {
        let mut original = object();
        let (symbols, _) = section(&original, 2);
        original[symbols + 24 + 4] = 0x22; // STB_WEAK, STT_FUNC
        LE64.put(&mut original, symbols + 24 + 6, 2, 0);
        assert!(strengthen_references(&original, |name| name == b"g").is_none());
        let data = strengthen_references(&original, |name| name == b"f").unwrap();
        assert_eq!(data[symbols + 24 + 4], 0x12);
        assert_eq!(data.len(), original.len());
    }

    #[test]
    fn visibility_rewrite_preserves_processor_bits_and_unrelated_symbols() {
        let mut original = object();
        let (symbols, _) = section(&original, 2);
        original[symbols + 24 + 5] = 0x80;
        assert!(constrain_visibility(&original, |_, old| old).is_none());
        let rewritten = constrain_visibility(&original, |name, old| if name == b"f" { 2 } else { old }).unwrap();
        assert_eq!(rewritten[symbols + 24 + 5], 0x82);
        original[symbols + 24 + 5] = 0x82;
        assert_eq!(rewritten, original);
    }
}
