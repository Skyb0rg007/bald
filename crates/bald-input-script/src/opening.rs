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
}
impl Groups {
    pub fn enter(&mut self, group: u32, units: usize, scripts: &mut [ImplicitScript]) {
        if self.group != group {
            self.finish(units, scripts);
            self.group = group;
            self.first = scripts.len();
        }
    }
    pub fn finish(&self, units: usize, scripts: &mut [ImplicitScript]) {
        if self.group != 0 {
            for script in &mut scripts[self.first..] {
                script.group_end = Some(script.group_end.unwrap_or(0).max(units));
            }
        }
    }
}
