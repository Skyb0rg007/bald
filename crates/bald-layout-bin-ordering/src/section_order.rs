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
            self.globs
                .iter()
                .find(|(_, glob)| bald_symbol_pattern::matches_glob(glob, name))
                .map(|&(i, _)| i)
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
            let end = start
                + plan.items[start..]
                    .iter()
                    .take_while(|item| matches!(item, ScriptItem::Input { .. }))
                    .count();
            plan.items[start..end].sort_by_key(|item| {
                let ScriptItem::Input { section, .. } = item else {
                    unreachable!()
                };
                let file = files[section.file().index()];
                ranks
                    .get(file.section_name(&file.sections[section.section().index()]))
                    .map_or((false, 0), |rank| (true, rank))
            });
            start = end;
        }
    }
}
