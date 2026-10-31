//! GNU script opening phases and nested GROUP rescan boundaries.
use crate::{ImplicitScript, ProvidePhase};
pub fn inherit(scripts: &mut [ImplicitScript], inherited: bool, lld: bool) -> bool {
    let after = !lld && (inherited || scripts.iter().any(|script| script.sections.is_some()));
    if after {
        for script in scripts {
            script.opening_phase = ProvidePhase::AfterDefault;
        }
    }
    after
}
#[derive(Default)]
pub struct Groups {
    group: u32,
    first: usize,
    first_unit: usize,
}
impl Groups {
    pub fn enter(&mut self, group: u32, units: usize, scripts: &mut [ImplicitScript]) {
        if self.group != group {
            self.finish(units, scripts);
            self.group = group;
            self.first = scripts.len();
            self.first_unit = units;
        }
    }
    pub fn finish(&self, units: usize, scripts: &mut [ImplicitScript]) {
        if self.group != 0 {
            for script in &mut scripts[self.first..] {
                script.group_end = Some(script.group_end.unwrap_or(0).max(units));
                script.scan_group = Some(self.first_unit..units);
            }
        }
    }
}
/// One original input-boundary event, before its inputs are flattened.
#[derive(Clone, Copy, Hash)]
pub struct Position {
    pub index: usize,
    pub start: usize,
    pub order: u64,
    pub group: bool,
    pub deferred: bool,
}
/// GNU opening-time directives, allocated only for positional script effects.
#[derive(Clone, Default)]
pub struct Extraction {
    pub entry: Option<Option<bald_script_name::Name>>,
    pub definitions: Vec<(Vec<u8>, usize, bool)>,
    pub externs: Vec<(bald_script_name::Name, usize)>,
    pub positions: Vec<Position>,
    pub extern_positions: Vec<Position>,
}

pub fn record(slot: &mut Option<Box<crate::CliScriptOrder>>, script: &crate::ImplicitScript) {
    let assigns = script
        .assignments
        .iter()
        .chain(script.sections.iter().flat_map(crate::provide::assignments));
    if script.assignments.is_empty() && script.sections.is_none() && script.externs.is_empty() {
        return;
    }
    let records = slot.get_or_insert_default().opening.get_or_insert_default();
    for assign in assigns.filter(|assign| assign.name.as_bytes() != b".") {
        let offset = script
            .provide_positions
            .binary_search_by_key(&assign.id, |(id, _)| *id)
            .map_or(0, |at| script.provide_positions[at].1);
        let position = script.load_position + offset;
        records.positions.push(Position {
            index: records.definitions.len(),
            start: script.scan_group.as_ref().map_or(position, |g| g.start),
            order: 2 * script.position as u64 + 1,
            group: script.scan_group.is_some(),
            deferred: script.sections.is_some(),
        });
        records
            .definitions
            .push((assign.name.as_bytes().to_vec(), position, assign.provide));
    }
    for name in &script.externs {
        records.extern_positions.push(Position {
            index: records.externs.len(),
            start: script
                .scan_group
                .as_ref()
                .map_or(script.load_position, |g| g.start),
            order: 2 * script.position as u64 + 1,
            group: script.scan_group.is_some(),
            deferred: script.sections.is_some(),
        });
        records.externs.push((name.clone(), script.load_position));
    }
}

/// Implicit EXTERN always supplies a GC root, without promoting a prior weak undefined.
#[inline]
pub fn gc_roots(
    order: &Option<Box<crate::CliScriptOrder>>,
    mut roots: Vec<bald_script_name::Name>,
    preserve_force: bool,
) -> (
    Vec<bald_script_name::Name>,
    Option<Vec<bald_script_name::Name>>,
) {
    let externs = order
        .as_ref()
        .and_then(|o| o.opening.as_ref())
        .map_or(&[][..], |o| o.externs.as_slice());
    let force = (preserve_force || !externs.is_empty()).then(|| roots.clone());
    roots.extend(externs.iter().map(|(name, _)| name.clone()));
    (roots, force)
}
