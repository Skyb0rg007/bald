//! The COFF symbol table a GNU ld PE image ends with: the inputs' named
//! function and data symbols at their image addresses, which `nm` and
//! gdb read, and the string table holding long symbol and section names
//! (`/N` in a section header names offset N). lld-link writes long names
//! only for discardable sections and cuts the rest, which are mapped at
//! run time, to their first 8 bytes.

use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_LABEL, IMAGE_SYM_CLASS_STATIC,
    IMAGE_SYM_CLASS_WEAK_EXTERNAL,
};
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::{Def, OutSec, Placement};
use bald_pe_write_types::OutputSectionId;
use bstr::BString;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;

type LinkerSymbol<'a> = (Cow<'a, [u8]>, u64, i16, u16);

/// What goes at the end of the image.
pub struct Inputs<'a> {
    pub objects: &'a [CoffObject<'a>],
    pub placements: &'a [Vec<Placement>],
    pub outsecs: &'a [OutSec],
    pub order: &'a [OutputSectionId],
    /// Section number of each output section (1-based, 0 for none).
    pub section_numbers: &'a [u16],
    /// Each input symbol's RVA (`u64::MAX` for none).
    pub local_rvas: &'a [Vec<u64>],
    /// The definitions resolution chose: an input's external symbol is
    /// listed only where it won, and the linker's own are listed too.
    pub definitions: &'a NameMap<'a, Def>,
    pub absolutes: &'a FxHashMap<&'a [u8], u64>,
    pub unresolved: &'a FxHashSet<&'a [u8]>,
    /// Import address slots (`__imp_NAME`) and jump thunks (`NAME`) by name.
    pub import_slots: &'a FxHashMap<BString, u64>,
    pub import_thunks: &'a FxHashMap<BString, u64>,
    /// Whether to list symbols, or only hold long section names.
    pub symbols: bool,
    /// lld-link's table: the linker's own symbols only where an input
    /// refers to them (it lists the symbols of its input files).
    pub referenced_only: bool,
    /// lld-link's: long names only for discardable sections (the headers
    /// hold the others' first 8 bytes).
    pub discardable_long_names: bool,
    /// lld-link's warning for each long name written.
    pub warn_long_names: bool,
    /// GNU `--disable-long-section-names`: no long names at all.
    pub short_names: Option<bool>,
    /// GNU `-x`: no local (static) symbols.
    pub discard_locals: bool,
    /// GNU `--retain-symbols-file`: only these names.
    pub retain: Option<&'a [Vec<u8>]>,
}

/// Symbol records being written, with their string table.
struct Table<'a> {
    warnings: Vec<String>,
    records: Vec<u8>,
    strings: Vec<u8>,
    count: u32,
    /// `--retain-symbols-file`'s names; the rest are left out.
    retain: Option<FxHashSet<&'a [u8]>>,
}

impl Table<'_> {
    fn push(&mut self, name: &[u8], value: u64, section: i16, kind: u16, class: u8) {
        if self.retain.as_ref().is_some_and(|keep| !keep.contains(name)) {
            return;
        }
        self.push_kept(name, value, section, kind, class);
    }

    // The caller has already applied the retain-symbols filter.
    fn push_kept(&mut self, name: &[u8], value: u64, section: i16, kind: u16, class: u8) {
        if value > u64::from(u32::MAX) {
            self.warnings.push(format!(
                "stripping non-representable symbol '{}' (value {value:#x})",
                String::from_utf8_lossy(name)
            ));
            return;
        }
        let mut record = [0u8; 18];
        if name.len() <= 8 {
            record[..name.len()].copy_from_slice(name);
        } else {
            record[4..8].copy_from_slice(&(self.strings.len() as u32).to_le_bytes());
            self.strings.extend_from_slice(name);
            self.strings.push(0);
        }
        record[8..12].copy_from_slice(&(value as u32).to_le_bytes());
        record[12..14].copy_from_slice(&section.to_le_bytes());
        record[14..16].copy_from_slice(&kind.to_le_bytes());
        record[16] = class;
        self.records.extend_from_slice(&record);
        self.count += 1;
    }
}

/// The output section holding `rva` and its number, if any.
fn section_at(inputs: &Inputs<'_>, rva: u64) -> Option<(u64, i16)> {
    inputs.order.iter().find_map(|&id| {
        let out = &inputs.outsecs[id.index()];
        (out.rva <= rva && rva < out.rva + out.size.max(1))
            .then(|| (out.rva, inputs.section_numbers[id.index()] as i16))
    })
}

/// Append the symbol and string tables to `file` and point the COFF header
/// and long section names at them. Nothing when there is neither.
pub fn append(file: &mut Vec<u8>, inputs: &Inputs<'_>, warnings: &mut Vec<String>) {
    let mut table = Table {
        warnings: Vec::new(),
        records: Vec::new(),
        strings: vec![0u8; 4],
        count: 0,
        retain: (inputs.retain).map(|names| names.iter().map(Vec::as_slice).collect()),
    };
    if inputs.symbols {
        symbols(inputs, &mut table);
    }
    warnings.append(&mut table.warnings);
    let Table { records, mut strings, count, .. } = table;
    let short_names = inputs.short_names.unwrap_or_else(|| {
        !inputs.discardable_long_names
            && !inputs.order.iter().any(|id| inputs.outsecs[id.index()].name.starts_with(b".debug"))
    });
    let long_names: Vec<usize> = (0..inputs.order.len())
        .filter(|&k| {
            let out = &inputs.outsecs[inputs.order[k].index()];
            out.name.len() > 8
                && !short_names
                && (!inputs.discardable_long_names || out.chars & IMAGE_SCN_MEM_DISCARDABLE != 0)
        })
        .collect();
    if count == 0 && long_names.is_empty() {
        return;
    }
    let pe = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let coff = pe + 4;
    let optional = usize::from(u16::from_le_bytes([file[coff + 16], file[coff + 17]]));
    let headers = coff + 20 + optional;
    for k in long_names {
        let name = &inputs.outsecs[inputs.order[k].index()].name;
        if inputs.warn_long_names {
            warnings.push(format!(
                "section name {} is longer than 8 characters and will use a non-standard string table",
                String::from_utf8_lossy(name)
            ));
        }
        let field = long_section_name(strings.len());
        let at = headers + k * 40;
        file[at..at + 8].fill(0);
        file[at..at + field.len()].copy_from_slice(&field);
        strings.extend_from_slice(name);
        strings.push(0);
    }
    let size = strings.len() as u32;
    strings[..4].copy_from_slice(&size.to_le_bytes());
    let at = file.len() as u32;
    file[coff + 8..coff + 12].copy_from_slice(&at.to_le_bytes());
    file[coff + 12..coff + 16].copy_from_slice(&count.to_le_bytes());
    file.extend_from_slice(&records);
    file.extend_from_slice(&strings);
}

// COFF reserves // followed by six base-64 digits for large string offsets.
fn long_section_name(offset: usize) -> Vec<u8> {
    if offset <= 9_999_999 {
        return format!("/{offset}").into_bytes();
    }
    let mut name = b"//AAAAAA".to_vec();
    let mut offset = offset;
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for digit in name[2..].iter_mut().rev() {
        *digit = DIGITS[offset & 63];
        offset >>= 6;
    }
    name
}

/// The inputs' named symbols where they stand in the image, then the
/// linker's: its own definitions, absolute values and import entries.
fn symbols<'a>(inputs: &'a Inputs<'_>, table: &mut Table<'_>) {
    const IMAGE_SYM_ABSOLUTE: i16 = -1;
    const FUNCTION: u16 = 0x20;
    for (oi, object) in inputs.objects.iter().enumerate() {
        let mut index = 0;
        while index < object.symbols.len() {
            let symbol = &object.symbols[index];
            let at = index;
            index += 1 + usize::from(symbol.aux_count);
            let class = symbol.storage_class;
            // Auxiliary section definitions are not named input symbols.
            if symbol.section_number <= 0
                || !(class == IMAGE_SYM_CLASS_EXTERNAL
                    || (class == IMAGE_SYM_CLASS_STATIC || class == IMAGE_SYM_CLASS_LABEL && !inputs.referenced_only)
                        && !inputs.discard_locals)
            {
                continue;
            }
            let rva = inputs.local_rvas[oi][at];
            if rva == u64::MAX {
                continue;
            }
            let name = object.symbol_name(symbol);
            if name.is_empty()
                || (inputs.referenced_only
                    && class == IMAGE_SYM_CLASS_STATIC
                    && symbol.aux_count != 0
                    && symbol.sym_type == 0)
                || (!inputs.referenced_only && (name.starts_with(b".") || name.starts_with(b"$")))
            {
                continue;
            }
            // An external definition resolution passed over (a duplicate,
            // or one the linker's own replaced) is not the symbol.
            if class == IMAGE_SYM_CLASS_EXTERNAL
                && !inputs.definitions.get(name).is_some_and(|definition| definition.is_source(oi, at))
            {
                continue;
            }
            let placement = inputs.placements[oi][symbol.section_number as usize - 1];
            let out = &inputs.outsecs[placement.out.index()];
            let number = inputs.section_numbers[placement.out.index()];
            if number == 0 || out.name.starts_with(b".debug_") {
                continue;
            }
            let class = if class == IMAGE_SYM_CLASS_LABEL { IMAGE_SYM_CLASS_STATIC } else { class };
            table.push(name, rva - out.rva, number as i16, symbol.sym_type, class);
        }
    }
    // The rest in name order, for a reproducible table: (name, value,
    // section number, type).
    let referenced: Option<FxHashSet<&[u8]>> = inputs.referenced_only.then(|| {
        (inputs.objects.iter())
            .flat_map(|object| {
                (object.symbols.iter())
                    // References, weak ones, and absolute definitions,
                    // which resolve to the linker's values.
                    .filter(|symbol| {
                        symbol.section_number <= 0 && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                            || symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
                    })
                    .map(|symbol| object.symbol_name(symbol))
            })
            .collect()
    });
    let mut linker: Vec<LinkerSymbol<'a>> = Vec::new();
    let mut place = |name: Cow<'a, [u8]>, rva: u64, out: Option<OutputSectionId>, kind: u16| {
        let in_out = out
            .map(|id| (inputs.outsecs[id.index()].rva, inputs.section_numbers[id.index()] as i16))
            .filter(|&(_, number)| number != 0);
        if let Some((base, number)) = in_out.or_else(|| section_at(inputs, rva)) {
            linker.push((name, rva - base, number, kind));
        }
    };
    let synthetic: Vec<(&[u8], Def)> = inputs
        .definitions
        .par_iter()
        // Input records above require a matching Some(source) definition.
        // These unique, source-less definitions therefore cannot be listed yet.
        .filter(|(_, definition)| definition.source().is_none())
        .map(|(name, &definition)| (name, definition))
        .collect();
    for (name, definition) in synthetic {
        place(Cow::Borrowed(name), definition.rva, Some(definition.out), 0);
    }
    for (name, &rva) in inputs.import_thunks {
        if !inputs.definitions.contains_key(name.as_slice()) {
            place(Cow::Borrowed(name.as_slice()), rva, None, FUNCTION);
        }
    }
    for (name, &rva) in inputs.import_slots {
        let slot = [b"__imp_".as_slice(), name.as_slice()].concat();
        if !inputs.definitions.contains_key(&slot) {
            place(Cow::Owned(slot), rva, None, 0);
        }
    }
    for (&name, &value) in inputs.absolutes {
        if !inputs.definitions.contains_key(name) {
            // GNU partial links keep missing names undefined in the table;
            // their site-dependent relocation fallback is not an ABS value.
            let (value, section) = if value == u64::MAX && inputs.unresolved.contains(name) {
                (0, 0)
            } else {
                (value, IMAGE_SYM_ABSOLUTE)
            };
            linker.push((Cow::Borrowed(name), value, section, 0));
        }
    }
    if let Some(referenced) = &referenced {
        linker.retain(|(name, ..)| {
            referenced.contains(name.as_ref())
                || name
                    .strip_prefix(b"__imp_")
                    .is_some_and(|bare| referenced.contains(bare) && inputs.import_thunks.contains_key(bare))
        });
    }
    let prefiltered = if let Some(retain) = &table.retain
        && retain.len() < linker.len() / 4
    {
        // Retention depends only on the name, so duplicate survivors stay
        // unchanged. Compact sparse selections before sorting; dense ones
        // keep the original path to avoid an extra pass and repeated hashes.
        linker.retain(|(name, ..)| retain.contains(name.as_ref()));
        true
    } else {
        false
    };
    sort_linker(&mut linker);
    linker.dedup_by(|a, b| a.0 == b.0);
    if prefiltered {
        for (name, value, section, kind) in linker {
            table.push_kept(&name, value, section, kind, IMAGE_SYM_CLASS_EXTERNAL);
        }
    } else {
        for (name, value, section, kind) in linker {
            table.push(&name, value, section, kind, IMAGE_SYM_CLASS_EXTERNAL);
        }
    }
}

fn name_prefix(name: &[u8]) -> u128 {
    let mut prefix = [0; 16];
    let length = name.len().min(prefix.len());
    prefix[..length].copy_from_slice(&name[..length]);
    u128::from_be_bytes(prefix)
}

fn sort_linker(rows: &mut [LinkerSymbol<'_>]) {
    if rows.len() < 64 || rows.len() > u32::MAX as usize {
        rows.sort();
        return;
    }
    // Native bytes hold the numeric prefix without u128 alignment padding.
    // This one allocation remains 20 bytes per row, like the prior scratch.
    struct Key {
        prefix: [u8; 16],
        index: u32,
    }
    let mut keys: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(index, row)| Key { prefix: name_prefix(&row.0).to_ne_bytes(), index: index as u32 })
        .collect();
    keys.sort_unstable_by(|left, right| {
        u128::from_ne_bytes(left.prefix)
            .cmp(&u128::from_ne_bytes(right.prefix))
            .then_with(|| rows[left.index as usize].cmp(&rows[right.index as usize]))
    });
    for sorted in 0..rows.len() {
        let mut original = keys[sorted].index as usize;
        while original < sorted {
            original = keys[original].index as usize;
        }
        keys[sorted].index = original as u32;
        rows.swap(sorted, original);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_sort_preserves_symbol_tuple_order_and_duplicate_selection() {
        let mut rows = (0..257)
            .map(|index| {
                let name = format!("__imp_common_prefix_{}", index * 37 % 113).into_bytes();
                (Cow::Owned(name), (index % 19) as u64, (index % 3) as i16, (index % 5) as u16)
            })
            .collect::<Vec<_>>();
        for name in [b"".as_slice(), b"a", b"a\0", b"a\0b", b"\x80", b"\xff", b"__imp_common_prefix_"] {
            rows.push((Cow::Borrowed(name), 0, 1, 0));
        }
        let mut expected = rows.clone();
        expected.sort();
        super::sort_linker(&mut rows);
        assert_eq!(rows, expected);
    }

    #[test]
    fn long_section_offsets_fit_the_eight_byte_header() {
        for offset in [4usize, 9_999_999, 10_000_000, u32::MAX as usize] {
            let field = long_section_name(offset);
            assert!(field.len() <= 8);
            let decoded = if field.starts_with(b"//") {
                field[2..].iter().fold(0usize, |value, byte| {
                    let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                    value * 64 + digits.iter().position(|digit| digit == byte).unwrap()
                })
            } else {
                std::str::from_utf8(&field[1..]).unwrap().parse().unwrap()
            };
            assert_eq!(decoded, offset);
        }
    }
    #[test]
    fn a_large_symbol_table_does_not_overwrite_the_long_named_section_header() {
        let name = "x".repeat(10_000_000);
        let id = OutputSectionId::from_usize_unchecked(0);
        let definitions = NameMap::from_groups(&[vec![(name.as_bytes(), Def::synthetic(0x1000, id))]], |_, _| {});
        let outsecs = [OutSec {
            name: b".longsection".to_vec(),
            chars: 0x40000040,
            align: 1,
            size: 4,
            rva: 0x1000,
            file_off: 0x200,
            has_raw: true,
            initialized_size: None,
        }];
        let inputs = Inputs {
            objects: &[],
            placements: &[],
            outsecs: &outsecs,
            order: &[id],
            section_numbers: &[1],
            local_rvas: &[],
            definitions: &definitions,
            absolutes: &FxHashMap::default(),
            unresolved: &rustc_hash::FxHashSet::default(),
            import_slots: &FxHashMap::default(),
            import_thunks: &FxHashMap::default(),
            symbols: true,
            referenced_only: false,
            discardable_long_names: false,
            warn_long_names: false,
            short_names: Some(false),
            discard_locals: false,
            retain: None,
        };
        let mut image = vec![0; 0x204];
        image[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        image[0xa0..0xa4].copy_from_slice(&4u32.to_le_bytes()); // VirtualSize
        append(&mut image, &inputs, &mut Vec::new());
        assert!(image[0x98..0xa0].starts_with(b"//"));
        assert_eq!(&image[0xa0..0xa4], &4u32.to_le_bytes());
        assert!(image.ends_with(b".longsection\0"));
    }
}
