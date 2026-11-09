// Sequential format oracle, derived from 1ae48ac93 and corrected against
// GNU ld 2.44 / LLD 23 for section-string and resolved-input symbol ordering.
//! The COFF symbol table a GNU ld PE image ends with: the inputs' named
//! function and data symbols at their image addresses, which `nm` and
//! gdb read, and the string table holding long symbol and section names
//! (`/N` in a section header names offset N). lld-link writes long names
//! only for discardable sections and cuts the rest, which are mapped at
//! run time, to their first 8 bytes.

use bald_coff_types::{
    IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_LABEL, IMAGE_SYM_CLASS_STATIC,
    IMAGE_SYM_CLASS_WEAK_EXTERNAL,
};
use bald_pe_write_plan::Def;
use bald_pe_write_types::OutputSectionId;
use rayon::prelude::*;
use rustc_hash::FxHashSet;

use bald_pe_coff_symtab::Inputs;

/// Symbol records being written, with their string table.
struct Table<'a> {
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
        records: Vec::new(),
        strings: vec![0u8; 4],
        count: 0,
        retain: (inputs.retain).map(|names| names.iter().map(Vec::as_slice).collect()),
    };
    let long_names: Vec<usize> = (0..inputs.order.len())
        .filter(|&k| {
            let out = &inputs.outsecs[inputs.order[k].index()];
            out.name.len() > 8
                && !inputs.short_names.unwrap_or(false)
                && (!inputs.discardable_long_names || out.chars & IMAGE_SCN_MEM_DISCARDABLE != 0)
        })
        .collect();
    if !inputs.symbols && long_names.is_empty() {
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
        let field = long_section_name(table.strings.len());
        let at = headers + k * 40;
        file[at..at + 8].fill(0);
        file[at..at + field.len()].copy_from_slice(&field);
        table.strings.extend_from_slice(name);
        table.strings.push(0);
    }
    if inputs.symbols {
        symbols(inputs, &mut table);
    }
    let Table { records, mut strings, count, .. } = table;
    if count == 0 && strings.len() == 4 {
        return;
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
fn symbols(inputs: &Inputs<'_>, table: &mut Table<'_>) {
    const IMAGE_SYM_ABSOLUTE: i16 = -1;
    const FUNCTION: u16 = 0x20;
    let mut listed: FxHashSet<&[u8]> = FxHashSet::default();
    if inputs.referenced_only {
        lld_symbols(inputs, table, &mut listed);
    } else {
        for (oi, object) in inputs.objects.iter().enumerate() {
            let mut index = 0;
            while index < object.symbols.len() {
                let symbol = &object.symbols[index];
                let at = index;
                index += 1 + usize::from(symbol.aux_count);
                let class = symbol.storage_class;
                // Section symbols, labels and compiler temporaries start with
                // `.` or `$`. Auxiliary records are not copied.
                if symbol.section_number <= 0
                    || !(class == IMAGE_SYM_CLASS_EXTERNAL || class == IMAGE_SYM_CLASS_STATIC && !inputs.discard_locals)
                {
                    continue;
                }
                let name = object.symbol_name(symbol);
                let rva = inputs.local_rvas[oi][at];
                if name.is_empty() || name.starts_with(b".") || name.starts_with(b"$") || rva == u64::MAX {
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
                table.push(name, rva - out.rva, number as i16, symbol.sym_type, class);
                if class == IMAGE_SYM_CLASS_EXTERNAL {
                    listed.insert(name);
                }
            }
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
    let mut linker: Vec<(Vec<u8>, u64, i16, u16)> = Vec::new();
    let mut place = |name: Vec<u8>, rva: u64, out: Option<OutputSectionId>, kind: u16| {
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
        .filter(|(name, definition)| definition.source().is_none() && !listed.contains(name))
        .map(|(name, &definition)| (name, definition))
        .collect();
    for (name, definition) in synthetic {
        place(name.to_vec(), definition.rva, Some(definition.out), 0);
    }
    for (name, &rva) in inputs.import_thunks {
        if !listed.contains(name.as_slice()) && !inputs.definitions.contains_key(name.as_slice()) {
            place(name.as_slice().to_vec(), rva, None, FUNCTION);
        }
    }
    for (name, &rva) in inputs.import_slots {
        let slot = [b"__imp_".as_slice(), name.as_slice()].concat();
        if !listed.contains(slot.as_slice()) && !inputs.definitions.contains_key(&slot) {
            place(slot, rva, None, 0);
        }
    }
    for (&name, &value) in inputs.absolutes {
        if !listed.contains(name) && !inputs.definitions.contains_key(name) {
            linker.push((name.to_vec(), value, IMAGE_SYM_ABSOLUTE, 0));
        }
    }
    if let Some(referenced) = &referenced {
        linker.retain(|(name, ..)| {
            referenced.contains(name.as_slice())
                || name
                    .strip_prefix(b"__imp_")
                    .is_some_and(|bare| referenced.contains(bare) && inputs.import_thunks.contains_key(bare))
        });
    }
    linker.sort();
    linker.dedup_by(|a, b| a.0 == b.0);
    for (name, value, section, kind) in linker {
        table.push(&name, value, section, kind, IMAGE_SYM_CLASS_EXTERNAL);
    }
}

// LLD's symbol slots retain first-input-name order; each global slot reads
// its chosen definition, even when that first input merely referenced it.
fn lld_symbols<'a>(inputs: &'a Inputs<'_>, table: &mut Table<'_>, listed: &mut FxHashSet<&'a [u8]>) {
    for (oi, object) in inputs.objects.iter().enumerate() {
        for (si, symbol) in object.symbols.iter().enumerate() {
            if symbol.storage_class == IMAGE_SYM_CLASS_LABEL
                || symbol.storage_class == IMAGE_SYM_CLASS_STATIC && symbol.aux_count != 0
            {
                continue;
            }
            let name = object.symbol_name(symbol);
            let global = matches!(symbol.storage_class, IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_WEAK_EXTERNAL);
            if name.is_empty()
                || matches!(name, b"@feat.00" | b"@comp.id")
                || symbol.section_number == -2
                || global && listed.contains(name)
            {
                continue;
            }
            let (value, section, kind, class) = if global {
                if let Some(definition) = inputs.definitions.get(name) {
                    let (kind, storage) = match definition.source() {
                        None => (0, IMAGE_SYM_CLASS_EXTERNAL),
                        Some((file, index)) => {
                            let Some(chosen) = inputs.objects.get(file).and_then(|o| o.symbols.get(index)) else {
                                continue;
                            };
                            if chosen.storage_class == IMAGE_SYM_CLASS_STATIC && chosen.aux_count != 0 {
                                continue;
                            }
                            (chosen.sym_type, chosen.storage_class)
                        }
                    };
                    let out = &inputs.outsecs[definition.out.index()];
                    let number = inputs.section_numbers[definition.out.index()] as i16;
                    let location = if number != 0 && out.rva <= definition.rva {
                        Some((out.rva, number))
                    } else {
                        section_at(inputs, definition.rva)
                    };
                    let Some((base, number)) = location else {
                        continue;
                    };
                    (definition.rva - base, number, kind, storage)
                } else if let Some(&value) = inputs.absolutes.get(name) {
                    (value, -1, 0, IMAGE_SYM_CLASS_EXTERNAL)
                } else {
                    continue;
                }
            } else {
                if inputs.discard_locals || symbol.storage_class != IMAGE_SYM_CLASS_STATIC || symbol.section_number <= 0
                {
                    continue;
                }
                let value = inputs.local_rvas[oi][si];
                if value == u64::MAX {
                    continue;
                }
                let output = inputs.placements[oi][symbol.section_number as usize - 1].out;
                let out = &inputs.outsecs[output.index()];
                let number = inputs.section_numbers[output.index()] as i16;
                if number == 0 || out.name.starts_with(b".debug_") {
                    continue;
                }
                (value - out.rva, number, symbol.sym_type, IMAGE_SYM_CLASS_STATIC)
            };
            table.push(name, value, section, kind, class);
            if global {
                listed.insert(name);
            }
        }
    }
}
