use crate::{MapLayout, canonical_ifunc, contribution, extra_symbols, symbol_name, thunks};
use bald_elf_types::{STT_FILE, STT_SECTION, STT_TLS};
use bald_input_types::{FileId, FileRef, InputSectionId};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;
use std::io::Write;

struct Contribution {
    position: usize,
    input: InputSectionId,
    offset: u64,
    size: u64,
}

struct SymbolRow<'a> {
    row: usize,
    value: u64,
    size: u64,
    name: &'a [u8],
}

pub fn render(files: &[FileRef], resolution: &Resolution, layout: MapLayout<'_, '_>, demangle: bool) -> Vec<u8> {
    let width = if files.first().is_some_and(|file| file.elf32) { 8 } else { 16 };
    let mut positions = vec![usize::MAX; layout.outsecs.len()];
    for (position, &section) in layout.order.iter().enumerate() {
        positions[section.index()] = position;
    }
    let mut rows = Vec::new();
    for (file, placements) in layout.placements.iter().enumerate() {
        for (section, _) in placements.iter().enumerate() {
            let input = InputSectionId::from_usize_unchecked(file, section);
            if let Some((output, offset, size)) = contribution(files, layout, input)
                && positions[output.index()] != usize::MAX
            {
                rows.push(Contribution {
                    position: positions[output.index()],
                    input: InputSectionId::from_usize_unchecked(file, section),
                    offset,
                    size,
                });
            }
        }
    }
    rows.sort_unstable_by_key(|row| (row.position, row.offset, row.input));
    let mut row_of: FxHashMap<_, _> = rows.iter().enumerate().map(|(index, row)| (row.input, index)).collect();
    // Folded symbols belong under their representative's contribution.
    let by_address: FxHashMap<_, _> = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| row.size != 0)
        .map(|(index, row)| ((row.position, row.offset), index))
        .collect();
    for (fi, placements) in layout.placements.iter().enumerate() {
        for (si, placement) in placements.iter().enumerate() {
            let id = InputSectionId::from_usize_unchecked(fi, si);
            if layout.full.is_some_and(|full| full.sections.icf_folded.contains(&id))
                && let Some(output) = placement.out_sec.output_section()
                && let Some(&index) = by_address.get(&(positions[output.index()], placement.offset))
            {
                row_of.insert(id, index);
            }
        }
    }
    let mut symbols = symbols(files, resolution, layout, &row_of);
    symbols.sort_by_key(|symbol| (symbol.row, symbol.value));
    let extras = extra_symbols(files, resolution, layout, true);
    let thunks = thunks(layout);
    let mut out = Vec::with_capacity(128 * (rows.len() + symbols.len() + layout.order.len() + 1));
    let _ = writeln!(out, "{:>width$} {:>width$} {:>8} {:>5} Out     In      Symbol", "VMA", "LMA", "Size", "Align");
    let mut row_index = 0;
    let mut symbol_index = 0;
    for (position, &section) in layout.order.iter().enumerate() {
        let output = &layout.outsecs[section];
        prefix(&mut out, width, output.addr, output.lma.get(), output.size, output.align);
        out.extend_from_slice(&output.name);
        out.push(b'\n');
        if rows.get(row_index).is_none_or(|row| row.position != position)
            && !extras.iter().any(|extra| extra.output == section)
            && !thunks.iter().any(|(owner, _, _)| *owner == section)
        {
            prefix(&mut out, width, output.addr, output.lma.get(), output.size, output.align);
            out.extend_from_slice(b"        <internal>:(");
            out.extend_from_slice(&output.name);
            out.extend_from_slice(b")\n");
        }
        while let Some(row) = rows.get(row_index).filter(|row| row.position == position) {
            let object = files[row.input.file().index()];
            let section = row.input.section().index();
            let header = &object.sections[section];
            let size = row.size;
            let address = output.addr + row.offset;
            let load = output.lma.get() + row.offset;
            prefix(&mut out, width, address, load, size, header.sh_addralign.max(1));
            out.extend_from_slice(b"        ");
            out.extend_from_slice(&object.origin.source(object.name).display_bytes());
            out.extend_from_slice(b":(");
            out.extend_from_slice(object.section_name(header));
            if layout.placements[row.input.file().index()][section].out_sec == bald_layout_placement::EH_FRAME_SEC {
                let _ = write!(out, "+0x{:x}", row.offset);
            }
            out.extend_from_slice(b")\n");
            while let Some(symbol) = symbols.get(symbol_index).filter(|symbol| symbol.row == row_index) {
                prefix(
                    &mut out,
                    width,
                    symbol.value,
                    load.wrapping_add(symbol.value.wrapping_sub(address)),
                    symbol.size,
                    1,
                );
                out.extend_from_slice(b"                ");
                out.extend_from_slice(&symbol_name(symbol.name, demangle, true));
                out.push(b'\n');
                symbol_index += 1;
            }
            row_index += 1;
        }
        for &(_, address, size) in thunks.iter().filter(|(owner, _, _)| *owner == section) {
            prefix(&mut out, width, address, output.lma.get() + address - output.addr, size, 4);
            out.extend_from_slice(b"        <internal>:(.text.thunk)\n");
        }
        for extra in extras.iter().filter(|extra| extra.output == section) {
            prefix(&mut out, width, extra.value, extra.value, extra.size, extra.align);
            out.extend_from_slice(b"        ");
            if let Some(file) = extra.file {
                out.extend_from_slice(&files[file].origin.source(files[file].name).display_bytes());
                out.extend_from_slice(b":(COMMON)\n");
            } else {
                out.extend_from_slice(b"<internal>:(");
                out.extend_from_slice(&output.name);
                out.extend_from_slice(b")\n");
            }
            prefix(&mut out, width, extra.value, extra.value, extra.size, 1);
            out.extend_from_slice(b"                ");
            out.extend_from_slice(&symbol_name(extra.name, demangle, true));
            out.push(b'\n');
        }
    }
    if let Some(script) = layout.script {
        for assign in script.symbol_assignments() {
            let Some(global) = resolution.lookup(assign.name.as_bytes()) else { continue };
            prefix(&mut out, width, global.value.resolved_value(), global.value.resolved_value(), 0, 1);
            out.extend_from_slice(b"                ");
            out.extend_from_slice(&symbol_name(global.name(), demangle, true));
            out.push(b'\n');
        }
    }
    out
}

fn symbols<'a>(
    files: &[FileRef<'a>],
    resolution: &Resolution<'a>,
    layout: MapLayout<'_, '_>,
    row_of: &FxHashMap<InputSectionId, usize>,
) -> Vec<SymbolRow<'a>> {
    let mut rows = Vec::with_capacity(resolution.globals.len());
    for (file, object) in files.iter().enumerate() {
        for (index, symbol) in object.symbols[..object.first_global].iter().enumerate() {
            let name = object.sym_name(symbol);
            if name.is_empty() || matches!(symbol.sym_type(), STT_FILE | STT_SECTION) {
                continue;
            }
            let Some(section) = object.sym_real_section(index) else { continue };
            let id = InputSectionId::new(FileId::from_usize_unchecked(file), section);
            let Some(&row) = row_of.get(&id) else { continue };
            let Some((output, offset, _)) = contribution(files, layout, id) else { continue };
            let value = layout.deletions.map_or(symbol.st_value, |deletions| deletions.remap(id, symbol.st_value));
            let mut value = if layout.placements[file][section.index()].out_sec == bald_layout_placement::MERGE_SEC {
                let full = layout.full.expect("merged contribution");
                let map = &full.sections.merge[layout.placements[file][section.index()].merge_map().index()];
                layout.outsecs[output].addr + map.map_offset(symbol.st_value).unwrap_or(offset)
            } else if layout.placements[file][section.index()].out_sec == bald_layout_placement::EH_FRAME_SEC {
                let full = layout.full.expect("unwind contribution");
                full.synthetic
                    .eh
                    .label((full.synthetic.eh_sec, layout.outsecs), id, symbol.st_value)
                    .unwrap_or(layout.outsecs[output].addr + offset)
            } else {
                layout.outsecs[output].addr + offset + value
            };
            if symbol.sym_type() == STT_TLS {
                value = value.wrapping_sub(layout.full.and_then(|full| full.synthetic.tls).map_or(0, |tls| tls.vaddr));
            }
            rows.push(SymbolRow { row, value, size: symbol_size(layout, id, symbol.st_value, symbol.st_size), name });
        }
    }
    for global in &resolution.globals {
        let Definition::Section(origin) = global.def else { continue };
        if canonical_ifunc(files, layout, global) {
            continue;
        }
        let object = files[origin.file.index()];
        let Some(section) = object.sym_real_section(origin.sym.index()) else { continue };
        let id = InputSectionId::new(origin.file, section);
        let Some(&row) = row_of.get(&id) else { continue };
        let symbol = &object.symbols[origin.sym.index()];
        rows.push(SymbolRow {
            row,
            value: if symbol.sym_type() == STT_TLS {
                global
                    .value
                    .resolved_value()
                    .wrapping_sub(layout.full.and_then(|full| full.synthetic.tls).map_or(0, |tls| tls.vaddr))
            } else {
                global.value.resolved_value()
            },
            size: symbol_size(layout, id, symbol.st_value, symbol.st_size),
            name: global.name(),
        });
    }
    rows
}

fn symbol_size(layout: MapLayout<'_, '_>, section: InputSectionId, start: u64, size: u64) -> u64 {
    if size == 0 {
        return 0;
    }
    // The same per-section view drives the final symbol table. Sections with
    // no instruction deletions, including ordinary debug inputs, stay unchanged.
    layout.deletions.map_or(size, |deletions| deletions.remap_size(section, start, size))
}

const SPACES: &[u8; 16] = b"                ";
const HEX: &[u8; 16] = b"0123456789abcdef";

#[inline]
fn hex(out: &mut Vec<u8>, mut value: u64, width: usize) {
    let mut digits = [0; 16];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = HEX[(value & 15) as usize];
        value >>= 4;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&SPACES[..width.saturating_sub(digits.len() - start)]);
    out.extend_from_slice(&digits[start..]);
}

#[inline]
fn decimal(out: &mut Vec<u8>, mut value: u64) {
    if value < 10 {
        out.extend_from_slice(&SPACES[..4]);
        out.push(b'0' + value as u8);
        return;
    }
    let mut digits = [0; 20];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&SPACES[..5usize.saturating_sub(digits.len() - start)]);
    out.extend_from_slice(&digits[start..]);
}

#[inline]
fn prefix(out: &mut Vec<u8>, width: usize, value: u64, load: u64, size: u64, align: u64) {
    hex(out, value, width);
    out.push(b' ');
    hex(out, load, width);
    out.push(b' ');
    hex(out, size, 8);
    out.push(b' ');
    decimal(out, align);
    out.push(b' ');
}

#[cfg(test)]
mod tests {
    use super::prefix;

    #[test]
    fn map_numeric_columns_match_standard_formatting_at_width_boundaries() {
        let values = [0, 1, 9, 10, 15, 16, u32::MAX as u64, 1u64 << 32, u64::MAX];
        for width in [8, 16] {
            for value in values {
                for size in values {
                    for align in [0, 1, 4, 16, 256, u64::MAX] {
                        let load = value.wrapping_add(1);
                        let mut actual = Vec::new();
                        prefix(&mut actual, width, value, load, size, align);
                        let expected = format!("{value:>width$x} {load:>width$x} {size:>8x} {align:>5} ");
                        assert_eq!(actual, expected.as_bytes());
                    }
                }
            }
        }
    }
}
