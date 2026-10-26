//! Group rescan boundaries retain original CLI group identities after deferral.
use crate::RawGroup;
use bald_args_common::Input;
use bald_input_script::{ImplicitScript, ProvidePhase};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct GroupEnds {
    ends: BTreeMap<u32, Option<usize>>,
}
impl GroupEnds {
    pub fn new(inputs: &[Input<'_>], groups: &[anyhow::Result<RawGroup<'_>>]) -> Self {
        let mut result = Self::default();
        for group in groups.iter().flatten() {
            if let RawGroup::Script(_, _, scripts, _) = group {
                for script in scripts {
                    if script.opening_phase != ProvidePhase::BeforeDefault
                        || (script.provide_positions.is_empty()
                            && !script.assignments.iter().any(|assign| assign.provide))
                    {
                        continue;
                    }
                    let id = inputs.get(script.position).map_or(0, |input| input.group);
                    if id != 0 {
                        result.ends.entry(id).or_insert(None);
                    }
                }
            }
        }
        result
    }
    pub fn before(&mut self, group: u32, at: usize) {
        if self.ends.is_empty() {
            return;
        }
        if let Some(end) = self.ends.get_mut(&group)
            && end.is_none()
        {
            *end = Some(at);
        }
    }
    pub fn after(&mut self, group: u32, before: usize, after: usize) {
        if before == after || self.ends.is_empty() {
            return;
        }
        if let Some(end) = self.ends.get_mut(&group) {
            *end = Some(end.unwrap_or(0).max(after));
        }
    }
    pub fn assign(self, inputs: &[Input<'_>], scripts: &mut [ImplicitScript]) {
        if self.ends.is_empty() {
            return;
        }
        for script in scripts {
            let id = inputs.get(script.position).map_or(0, |input| input.group);
            if let Some(Some(end)) = self.ends.get(&id) {
                script.group_end = Some(script.group_end.unwrap_or(0).max(*end));
            }
        }
    }
}
