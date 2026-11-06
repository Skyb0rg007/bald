//! Refresh input-section and symbol sizes in retained ELF maps. Patch plans
//! keep output geometry, symbol values and input order fixed.
use bald_fast_relink_plan::FastPatchPlan;
use bald_input_cache_patch::PatchMode;
use std::collections::HashMap;

pub fn rewrite(bytes: &[u8], plan: &FastPatchPlan) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let lld = text.lines().next()?.contains("VMA");
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    for file in &plan.output.files {
        let Ok(view) = bald_elf64_view::Elf64View::parse(&file.data) else {
            // Archives need member report identities before resized members
            // can safely reuse the retained map.
            if !file.symsize_commits.is_empty() || file.secs.iter().any(|s| matches!(s.mode, PatchMode::Resize { .. }))
            {
                return None;
            }
            continue;
        };
        let symbols = if lld { symbol_sizes(view, &file.data)? } else { HashMap::new() };
        for section in &file.drifted {
            let header = view.section(section.index())?;
            let name = String::from_utf8_lossy(view.section_name(header)?);
            let suffix = if lld { format!("        {}:({name})", file.path) } else { format!(" {}", file.path) };
            let mut found = None;
            for i in 0..lines.len() {
                if !lines[i].ends_with(&suffix) {
                    continue;
                }
                let numeric = if lld {
                    lines[i].strip_suffix(&suffix)?
                } else if name.len() <= 14 {
                    let prefix = format!(" {name:<14} ");
                    let Some(rest) = lines[i].strip_prefix(&prefix) else { continue };
                    rest.strip_suffix(&suffix)?
                } else {
                    if i == 0 || lines[i - 1] != format!(" {name}") {
                        continue;
                    }
                    lines[i].strip_suffix(&suffix)?
                };
                let fields: Vec<_> = numeric.split_whitespace().collect();
                if fields.len() != if lld { 4 } else { 2 } {
                    return None;
                }
                if found.replace(i).is_some() {
                    return None;
                }
            }
            let Some(i) = found else { continue };
            replace_size(
                &mut lines[i],
                if lld { 2 } else { if name.len() <= 14 { 2 } else { 1 } },
                header.size(),
                lld,
            )?;
            if lld {
                // Symbol rows belong to this contribution until the next input
                // or output row. Addresses and ordering were proven by the patch.
                for row in &mut lines[i + 1..] {
                    let fields: Vec<_> = row.split_whitespace().collect();
                    if fields.len() < 5 || !row.contains("                ") {
                        break;
                    }
                    // Input rows have eight spaces after the alignment field;
                    // symbols have sixteen. Inspect that delimiter exactly.
                    let name_start = field_end(row, 3)?;
                    let rest = &row[name_start..];
                    if !rest.starts_with("                 ") {
                        break;
                    }
                    let name = rest.trim_start();
                    let size = *symbols.get(&(section.index(), name))?;
                    replace_size(row, 2, size, true)?;
                }
            }
        }
    }
    Some((lines.join("\n") + "\n").into_bytes())
}

fn field_end(row: &str, field: usize) -> Option<usize> {
    let mut fields = row.split_whitespace();
    let value = fields.nth(field)?;
    Some(value.as_ptr() as usize - row.as_ptr() as usize + value.len())
}

fn replace_size(row: &mut String, field: usize, size: u64, lld: bool) -> Option<()> {
    let end = field_end(row, field)?;
    let old = row[..end].split_whitespace().last()?;
    let start = end - old.len();
    let width: usize = if lld { 8 } else { 10 };
    // Replace the complete padded size column, retaining all other columns.
    let column = start.saturating_sub(width.saturating_sub(old.len()));
    let value = if lld { format!("{size:>8x}") } else { format!("{size:#10x}") };
    row.replace_range(column..end, &value);
    Some(())
}

fn symbol_sizes<'a>(view: bald_elf64_view::Elf64View<'a>, data: &'a [u8]) -> Option<HashMap<(usize, &'a str), u64>> {
    let mut sizes = HashMap::new();
    for header in view.sections().filter(|header| header.section_type() == 2) {
        let table = bald_elf64_view::SymbolTable::parse(data, header).ok()?;
        let strings = view.section(header.link() as usize)?.file_range(data.len())?;
        let strings = &data[strings];
        for symbol in table.symbols() {
            let tail = strings.get(symbol.name_offset() as usize..)?;
            let name = std::str::from_utf8(tail.get(..tail.iter().position(|&b| b == 0)?)?).ok()?;
            if !name.is_empty() {
                sizes.insert((symbol.section_index() as usize, name), symbol.size());
            }
        }
    }
    Some(sizes)
}
