//! Section-order files applied within script input runs, preserving commands.
use bald_input_types::FileRef;
use bald_layout_script_types::{ScriptItem, ScriptSecPlan};
use rustc_hash::FxHashMap;

pub struct Ranks<'a> {
    exact: FxHashMap<&'a [u8], usize>,
    globs: Vec<(usize, &'a str)>,
}
impl<'a> Ranks<'a> {
    pub fn new(lines: &'a [Vec<u8>]) -> Self {
        let glob = |line: &[u8]| line.iter().any(|b| matches!(b, b'*' | b'?' | b'['));
        Self {
            exact: lines
                .iter()
                .enumerate()
                .rev()
                .filter(|(_, line)| !glob(line))
                .map(|(i, line)| (line.as_slice(), i))
                .collect(),
            globs: lines
                .iter()
                .enumerate()
                .filter(|(_, line)| glob(line))
                .filter_map(|(i, line)| Some((i, std::str::from_utf8(line).ok()?)))
                .collect(),
        }
    }
    pub fn get(&self, name: &[u8]) -> Option<usize> {
        self.exact.get(name).copied().or_else(|| {
            self.globs.iter().find(|(_, glob)| bald_symbol_pattern::matches_glob(glob, name)).map(|&(i, _)| i)
        })
    }
}

pub fn apply(files: &[FileRef], lines: &[Vec<u8>], plans: &mut [ScriptSecPlan]) {
    if lines.is_empty() {
        return;
    }
    let ranks = Ranks::new(lines);
    for plan in plans {
        // Assignments, data and location-counter commands are barriers. Moving
        // an input across one would change the script's observable semantics.
        let mut start = 0;
        while start < plan.items.len() {
            if !matches!(plan.items[start], ScriptItem::Input { .. }) {
                start += 1;
                continue;
            }
            let end =
                start + plan.items[start..].iter().take_while(|item| matches!(item, ScriptItem::Input { .. })).count();
            plan.items[start..end].sort_by_key(|item| {
                let ScriptItem::Input { section, .. } = item else { unreachable!() };
                let file = files[section.file().index()];
                ranks
                    .get(file.section_name(&file.sections[section.section().index()]))
                    .map_or((false, 0), |rank| (true, rank))
            });
            start = end;
        }
    }
}

/// Indexed GNU input matching; the parser already indexes exact names and globs.
struct FragmentRanks<'a> {
    script: &'a bald_script_sections::Sections,
    specs: FxHashMap<bald_script_sections::InputSpecId, &'a bald_script_sections::InputSpec>,
}
impl<'a> FragmentRanks<'a> {
    fn new(script: &'a bald_script_sections::Sections) -> Self {
        let specs = script
            .commands()
            .iter()
            .filter_map(|command| command.output())
            .flat_map(|output| &output.body)
            .filter_map(|command| match command {
                bald_script_sections::SecCommand::Input(spec) => Some((spec.rank, spec)),
                bald_script_sections::SecCommand::Assign(_)
                | bald_script_sections::SecCommand::Data(_)
                | bald_script_sections::SecCommand::Fill(_) => None,
            })
            .collect();
        Self { script, specs }
    }
    fn get(&self, file: FileRef<'_>, section: usize, output: &[u8]) -> Option<(usize, usize)> {
        let header = &file.sections[section];
        let name = file.section_name(header);
        let Some(bald_script_sections::Place::Into { name: target, rank, .. }) =
            self.script.place(file.origin.source(file.name), name, header.sh_flags)
        else {
            return None;
        };
        if target != output {
            return None;
        }
        let spec = self.specs.get(&rank)?;
        Some((rank.index(), spec.sections.iter().position(|pattern| pattern.matches(name))?))
    }
}

/// GNU ordering fragments prepend their input statements to the named output.
pub fn fragment(
    files: &[FileRef],
    script: &bald_script_sections::Sections,
    deletions: &bald_layout_placement::Deletions,
    outputs: &mut bald_layout_script_types::OutSecs,
    placements: &mut [&mut [bald_layout_placement::Placement]],
    incremental: bool,
    base: Option<&bald_script_sections::Sections>,
) -> anyhow::Result<()> {
    for output in script.commands().iter().filter_map(|command| command.output()) {
        anyhow::ensure!(
            outputs.by_name.contains_key(output.name.as_bytes())
                || base.is_some_and(|s| s.commands().iter().filter_map(|c| c.output()).any(|o| o.name == output.name))
                || base.is_none_or(|s| s.insert().is_some() || s.default_precedes)
                    && bald_script_decls::default_script_section(output.name.as_bytes()),
            "section-ordering-file: output section {} must already exist",
            String::from_utf8_lossy(output.name.as_bytes())
        );
    }
    let ranks = FragmentRanks::new(script);
    let mut wanted = Vec::new();
    for (fi, file) in files.iter().enumerate() {
        for (si, placement) in placements[fi].iter().enumerate() {
            let Some(out) = placement.out_sec.output_section() else {
                continue;
            };
            if let Some(rank) = ranks.get(file, si, &outputs.secs[out].name) {
                wanted.push((rank, bald_input_types::InputSectionId::from_usize_unchecked(fi, si)));
            }
        }
    }
    wanted.sort_by_key(|&(rank, _)| rank);
    let wanted: Vec<_> = wanted.into_iter().map(|(_, section)| section).collect();
    bald_layout_bin_order::place_first(&wanted, files, deletions, placements, &mut outputs.secs, incremental);
    Ok(())
}

/// Apply the same prepend order to scripted outputs before their bodies replay.
pub fn fragment_plans(
    files: &[FileRef],
    script: &bald_script_sections::Sections,
    outputs: &bald_layout_script_types::OutSecs,
    plans: &mut [ScriptSecPlan],
) {
    let ranks = FragmentRanks::new(script);
    for plan in plans {
        let output = &outputs.secs[plan.out_sec].name;
        let mut start = 0;
        while start < plan.items.len() {
            if !matches!(plan.items[start], ScriptItem::Input { .. }) {
                start += 1;
                continue;
            }
            let end =
                start + plan.items[start..].iter().take_while(|item| matches!(item, ScriptItem::Input { .. })).count();
            plan.items[start..end].sort_by_key(|item| {
                let ScriptItem::Input { section, .. } = item else { unreachable!() };
                ranks.get(files[section.file().index()], section.section().index(), output).unwrap_or((usize::MAX, 0))
            });
            start = end;
        }
    }
}
