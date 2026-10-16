//! Refresh input-section sizes in the retained ELF map. Patch plans keep
//! output sections, symbol values and input order fixed; only the input
//! geometry printed by the report may change inside a function's slot.
use bald_fast_relink_plan::FastPatchPlan;
use bald_input_cache_patch::PatchMode;

pub fn rewrite(bytes: &[u8], plan: &FastPatchPlan) -> Option<Vec<u8>> {
    use std::fmt::Write as _;
    let mut lines: Vec<String> = std::str::from_utf8(bytes)
        .ok()?
        .lines()
        .map(str::to_owned)
        .collect();
    for file in &plan.output.files {
        let Ok(view) = bald_elf64_view::Elf64View::parse(&file.data) else {
            // A regular archive combines members into one transaction. Until
            // its per-member report names are carried by the plan, only its
            // equal-size changes can reuse the old map.
            if !file.symsize_commits.is_empty()
                || file
                    .secs
                    .iter()
                    .any(|s| matches!(s.mode, PatchMode::Resize { .. }))
            {
                return None;
            }
            continue;
        };
        for section in &file.drifted {
            let header = view.section(section.index())?;
            let name = String::from_utf8_lossy(view.section_name(header)?);
            let prefix = format!("    {name:<20} ");
            let suffix = format!(" {}", file.path);
            let matching: Vec<_> = lines
                .iter()
                .enumerate()
                .filter_map(|(i, line)| {
                    line.strip_prefix(&prefix)?
                        .strip_suffix(&suffix)
                        .map(|fields| (i, fields.to_owned()))
                })
                .collect();
            if matching.is_empty() {
                continue;
            }
            let [(i, fields)] = matching.as_slice() else {
                return None;
            };
            let mut fields = fields.split_whitespace();
            let address = u64::from_str_radix(fields.next()?.strip_prefix("0x")?, 16).ok()?;
            fields.next()?;
            if fields.next().is_some() {
                return None;
            }
            let mut row = String::new();
            write!(
                row,
                "    {name:<20} {address:>#18x} {:>#10x} {}",
                header.size(),
                file.path
            )
            .ok()?;
            lines[*i] = row;
        }
    }
    Some((lines.join("\n") + "\n").into_bytes())
}
