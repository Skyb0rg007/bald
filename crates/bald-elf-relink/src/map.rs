//! Refresh input and symbol sizes in the retained ELF map. Patch plans keep
//! output sections, addresses and input order fixed inside an incremental slot.
use bald_elf_types::{SHT_STRTAB, SHT_SYMTAB};
use bald_elf64_view::{Elf64View, SymbolTable};
use bald_fast_relink_plan::FastPatchPlan;
use bald_input_cache_patch::PatchMode;
use std::collections::BTreeMap;

pub fn rewrite(bytes: &[u8], plan: &FastPatchPlan) -> Option<Vec<u8>> {
    if !plan.output.files.iter().any(|file| {
        !file.symsize_commits.is_empty()
            || (plan.output.lld && file.symbol_sizes_changed)
            || file.secs.iter().any(|patch| matches!(patch.mode, PatchMode::Resize { .. }))
    }) {
        return Some(bytes.to_vec());
    }
    let mut lines: Vec<String> = std::str::from_utf8(bytes).ok()?.lines().map(str::to_owned).collect();
    let rows = Rows::new(&lines, plan.output.lld);
    for file in &plan.output.files {
        let Ok(view) = Elf64View::parse(&file.data) else {
            // A regular archive combines members into one transaction. Until
            // its per-member report names are carried by the plan, only its
            // equal-size changes can reuse the old map.
            if !file.symsize_commits.is_empty() || file.secs.iter().any(|s| matches!(s.mode, PatchMode::Resize { .. }))
            {
                return None;
            }
            continue;
        };
        let symbols =
            if plan.output.lld && file.symbol_sizes_changed { Some(symbol_sizes(&file.data, view)?) } else { None };
        let mut patches = BTreeMap::new();
        for patch in file.secs.iter().filter(|patch| patch.out_off.is_some()) {
            patches.entry(patch.src_off).and_modify(|old| *old = None).or_insert(Some(patch));
        }
        for section in &file.drifted {
            let header = view.section(section.index())?;
            let Some(range) = header.file_range(file.data.len()) else { continue };
            let Some(patch) = patches.get(&range.start) else { continue };
            let patch = (*patch)?;
            let resized = matches!(patch.mode, PatchMode::Resize { .. });
            if !resized && symbols.is_none() {
                continue;
            }
            // Existing instruction deletions affect both symbol sizes and
            // relative values. Their map rows need the full layout's remapping.
            if !resized && symbols.is_some() && patch.size != header.size() {
                return None;
            }
            let name = String::from_utf8_lossy(view.section_name(header)?);
            let row = rows.get(&file.path, &name)?;
            if plan.output.lld {
                lld(&mut lines, row, section.index(), resized.then_some(header.size()), symbols.as_ref())?;
            } else {
                lines[row.index].replace_range(row.size, &format!("{:#10x}", header.size()));
            }
        }
    }
    Some((lines.join("\n") + "\n").into_bytes())
}

/// Numeric column boundaries, including the field's leading alignment spaces.
fn column(text: &str, index: usize) -> Option<std::ops::Range<usize>> {
    let mut end = 0;
    for position in 0..=index {
        let start = end + usize::from(position != 0);
        let digits = text.get(start..)?.find(|c: char| !c.is_ascii_whitespace())? + start;
        end = text[digits..].find(char::is_whitespace).map_or(text.len(), |n| digits + n);
        if position == index {
            return Some(start..end);
        }
    }
    None
}

#[derive(Clone)]
struct Row {
    index: usize,
    address: u64,
    size: std::ops::Range<usize>,
}

struct Rows {
    files: BTreeMap<String, BTreeMap<String, Option<Row>>>,
}

impl Rows {
    fn new(lines: &[String], lld: bool) -> Self {
        let mut rows = Self { files: BTreeMap::new() };
        for (index, line) in lines.iter().enumerate() {
            let parsed =
                if lld { lld_row(line) } else { gnu_row(line, index.checked_sub(1).map(|i| lines[i].as_str())) };
            let Some((path, name, address, size)) = parsed else { continue };
            let sections = rows.files.entry(path.to_owned()).or_default();
            let row = Row { index, address, size };
            sections.entry(name.to_owned()).and_modify(|old| *old = None).or_insert(Some(row));
        }
        rows
    }

    fn get(&self, path: &str, name: &str) -> Option<Row> {
        self.files.get(path)?.get(name)?.clone()
    }
}

type ParsedRow<'a> = (&'a str, &'a str, u64, std::ops::Range<usize>);

fn gnu_row<'a>(line: &'a str, previous: Option<&'a str>) -> Option<ParsedRow<'a>> {
    let (name, fields) = if let Some(fields) = line.strip_prefix("                ") {
        let name = previous?.strip_prefix(' ')?;
        if name.len() <= 14 {
            return None;
        }
        (name, fields)
    } else {
        let name = line.strip_prefix(' ')?.split_ascii_whitespace().next()?;
        if name.len() > 14 {
            return None;
        }
        (name, line.strip_prefix(&format!(" {name:<14} "))?)
    };
    let size = column(fields, 1)?;
    let address = u64::from_str_radix(fields[..column(fields, 0)?.end].trim().strip_prefix("0x")?, 16).ok()?;
    u64::from_str_radix(fields[size.clone()].trim().strip_prefix("0x")?, 16).ok()?;
    let path = fields[size.end..].strip_prefix(' ')?;
    let start = line.len() - fields.len();
    Some((path, name, address, start + size.start..start + size.end))
}

fn lld_row(line: &str) -> Option<ParsedRow<'_>> {
    let align = column(line, 3)?;
    let label = line[align.end..].strip_prefix("         ")?;
    if label.starts_with(' ') {
        return None;
    }
    let (path, name) = label.rsplit_once(":(")?;
    let name = name.strip_suffix(')')?;
    let address = u64::from_str_radix(line.split_ascii_whitespace().next()?, 16).ok()?;
    Some((path, name, address, column(line, 2)?))
}

type Sizes<'a> = BTreeMap<(usize, u64, &'a [u8]), Option<u64>>;

fn symbol_sizes<'a>(data: &'a [u8], view: Elf64View<'_>) -> Option<Sizes<'a>> {
    let mut sizes = BTreeMap::new();
    for header in view.sections().filter(|header| header.section_type() == SHT_SYMTAB) {
        SymbolTable::parse(data, header).ok()?;
        let strings = view.section(header.link() as usize)?;
        if strings.section_type() != SHT_STRTAB {
            return None;
        }
        let strings = data.get(strings.file_range(data.len())?)?;
        for symbol in data.get(header.file_range(data.len())?)?.as_chunks::<24>().0 {
            let offset = u32::from_le_bytes(symbol[..4].try_into().ok()?) as usize;
            let name = strings.get(offset..)?;
            let name = &name[..name.iter().position(|&byte| byte == 0)?];
            let section = u16::from_le_bytes(symbol[6..8].try_into().ok()?) as usize;
            let value = u64::from_le_bytes(symbol[8..16].try_into().ok()?);
            let size = u64::from_le_bytes(symbol[16..24].try_into().ok()?);
            sizes
                .entry((section, value, name))
                .and_modify(|old| {
                    if *old != Some(size) {
                        *old = None;
                    }
                })
                .or_insert(Some(size));
        }
    }
    Some(sizes)
}

fn lld(lines: &mut [String], row: Row, section: usize, size: Option<u64>, symbols: Option<&Sizes<'_>>) -> Option<()> {
    if let Some(size) = size {
        lines[row.index].replace_range(row.size, &format!("{size:>8x}"));
    }
    if let Some(symbols) = symbols {
        for line in &mut lines[row.index + 1..] {
            let align = column(line, 3)?;
            let Some(name) = line[align.end..].strip_prefix("                 ") else { break };
            let value = u64::from_str_radix(line.split_ascii_whitespace().next()?, 16).ok()?;
            let size = (*symbols.get(&(section, value.checked_sub(row.address)?, name.as_bytes()))?)?;
            let range = column(line, 2)?;
            line.replace_range(range, &format!("{size:>8x}"));
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::{Rows, lld};
    use std::collections::BTreeMap;

    #[test]
    fn gnu_contributions_keep_addresses_and_paths_in_both_name_layouts() {
        for name in [".text", ".text.a_long_function_name"] {
            let prefix = if name.len() <= 14 { format!(" {name:<14} ") } else { "                ".to_owned() };
            let mut lines =
                vec![format!(" {name}"), format!("{prefix}0x00000000000012d0       0x14 dir with spaces/a.o")];
            let row = Rows::new(&lines, false).get("dir with spaces/a.o", name).unwrap();
            lines[row.index].replace_range(row.size, &format!("{:#10x}", 12));
            assert_eq!(lines[1], format!("{prefix}0x00000000000012d0        0xc dir with spaces/a.o"));
        }
    }

    #[test]
    fn lld_refreshes_contribution_and_symbol_sizes_without_changing_other_rows() {
        let mut lines = vec![
            "            12d0             12d0       14     1         a.o:(.text)".to_owned(),
            "            12d0             12d0       14     1                 work".to_owned(),
            "            1300             1300        4     4         b.o:(.data)".to_owned(),
        ];
        let sizes = BTreeMap::from([((1, 0, b"work".as_slice()), Some(12))]);
        let row = Rows::new(&lines, true).get("a.o", ".text").unwrap();
        lld(&mut lines, row, 1, Some(12), Some(&sizes)).unwrap();
        assert!(lines[0].contains("        c     1         a.o:(.text)"));
        assert!(lines[1].contains("        c     1                 work"));
        assert!(lines[2].contains("        4     4         b.o:(.data)"));
    }

    #[test]
    fn ambiguous_or_missing_contributions_decline_replay() {
        let row = " .text          0x00000000000012d0       0x14 a.o".to_owned();
        assert!(Rows::new(&[row.clone(), row], false).get("a.o", ".text").is_none());
        assert!(Rows::new(&[], false).get("a.o", ".text").is_none());
    }

    #[test]
    fn lld_equal_size_contributions_still_refresh_symbol_sizes() {
        let mut lines = vec![
            "            12d0             12d0       14     1         a.o:(.text)".to_owned(),
            "            12d0             12d0       14     1                 work".to_owned(),
        ];
        let original = lines[0].clone();
        let sizes = BTreeMap::from([((1, 0, b"work".as_slice()), Some(12))]);
        let row = Rows::new(&lines, true).get("a.o", ".text").unwrap();
        lld(&mut lines, row, 1, None, Some(&sizes)).unwrap();
        assert_eq!(lines[0], original);
        assert!(lines[1].contains("        c     1                 work"));
    }
}
