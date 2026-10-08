//! The COFF symbol table a GNU ld PE image ends with: the inputs' named
//! function and data symbols at their image addresses, which `nm` and
//! gdb read, and the string table holding long symbol and section names
//! (`/N` in a section header names offset N).

use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC};
use bald_pe_write_plan::{OutSec, Placement};
use bald_pe_write_types::OutputSectionId;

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
    /// Whether to list symbols, or only hold long section names.
    pub symbols: bool,
}

/// Append the symbol and string tables to `file` and point the COFF header
/// and long section names at them. Nothing when there is neither.
pub fn append(file: &mut Vec<u8>, inputs: &Inputs<'_>) {
    let mut strings = vec![0u8; 4];
    let mut records = Vec::new();
    let mut count = 0u32;
    if inputs.symbols {
        for (oi, object) in inputs.objects.iter().enumerate() {
            let mut index = 0;
            while index < object.symbols.len() {
                let symbol = &object.symbols[index];
                let at = index;
                index += 1 + usize::from(symbol.aux_count);
                let class = symbol.storage_class;
                // Section symbols, labels and compiler temporaries start
                // with `.` or `$`. Auxiliary records are not copied.
                if symbol.section_number <= 0
                    || !(class == IMAGE_SYM_CLASS_EXTERNAL || class == IMAGE_SYM_CLASS_STATIC)
                {
                    continue;
                }
                let name = object.symbol_name(symbol);
                let rva = inputs.local_rvas[oi][at];
                if name.is_empty()
                    || name.starts_with(b".")
                    || name.starts_with(b"$")
                    || rva == u64::MAX
                {
                    continue;
                }
                let placement = inputs.placements[oi][symbol.section_number as usize - 1];
                let out = &inputs.outsecs[placement.out.index()];
                let number = inputs.section_numbers[placement.out.index()];
                if number == 0 || out.name.starts_with(b".debug_") {
                    continue;
                }
                let mut record = [0u8; 18];
                if name.len() <= 8 {
                    record[..name.len()].copy_from_slice(name);
                } else {
                    record[4..8].copy_from_slice(&(strings.len() as u32).to_le_bytes());
                    strings.extend_from_slice(name);
                    strings.push(0);
                }
                record[8..12].copy_from_slice(&((rva - out.rva) as u32).to_le_bytes());
                record[12..14].copy_from_slice(&number.to_le_bytes());
                record[14..16].copy_from_slice(&symbol.sym_type.to_le_bytes());
                record[16] = class;
                records.extend_from_slice(&record);
                count += 1;
            }
        }
    }
    let long_names: Vec<usize> = (0..inputs.order.len())
        .filter(|&k| inputs.outsecs[inputs.order[k].index()].name.len() > 8)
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
        let field = format!("/{}", strings.len());
        let at = headers + k * 40;
        file[at..at + 8].fill(0);
        file[at..at + field.len()].copy_from_slice(field.as_bytes());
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
