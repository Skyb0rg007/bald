//! Positional shared-library demand and regular-input event schedules.
#![forbid(clippy::pub_use)]
use bald_input_types::{DsoId, GlobalId};
use rustc_hash::{FxHashMap, FxHashSet};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

#[derive(Default)]
pub struct Demand {
    pub archive: bool,
    pub regular: bool,
    pub regular_diagnostic: bool,
    pub dso: bool,
    pub common: bool,
}
#[derive(Clone, Copy)]
pub enum RegularEvent<'link> {
    Demand(&'link [u8], bool),
    Definition(&'link [u8]),
    ScriptDefinition(&'link [u8]),
    WeakDefinition(&'link [u8]),
    CommonDefinition(&'link [u8]),
}
#[derive(Default)]
pub struct DemandState<'link> {
    pub dso_undefined_generation: usize,
    pub used_dsos: FxHashSet<DsoId>,
    pub direct_identities: Option<FxHashSet<DsoId>>,
    pub available_dsos: FxHashSet<DsoId>,
    pub unresolved: FxHashMap<&'link [u8], Demand>,
    pub strong_regular_defs: Option<FxHashSet<&'link [u8]>>,
    pub available_regular_defs: FxHashSet<&'link [u8]>,
    /// GNU LTO COMMON imports retain the provider selected by positional replay.
    pub common_providers: FxHashMap<&'link [u8], DsoId>,
    pub archive_order: Option<Vec<DsoId>>,
}
#[derive(Default)]
pub struct RegularSchedule<'link> {
    pub events: Vec<(usize, RegularEvent<'link>)>,
    pub next: usize,
    pub scheduled_definitions: FxHashSet<GlobalId>,
    pub definitions: BinaryHeap<Reverse<(usize, GlobalId)>>,
}

impl<'link> DemandState<'link> {
    pub fn define_regular(&mut self, name: &'link [u8], strong: bool) {
        self.available_regular_defs.insert(name);
        if strong && let Some(definitions) = &mut self.strong_regular_defs {
            definitions.insert(name);
        }
        self.unresolved.remove(name);
    }

    pub fn forgive_dso_demands(&mut self, names: impl Iterator<Item = &'link [u8]>) {
        for name in names {
            if let Some(demand) = self.unresolved.get_mut(name) {
                demand.dso = false;
            }
        }
    }
    pub fn dso_demand(&mut self, name: &'link [u8]) {
        self.unresolved
            .entry(name)
            .or_insert_with(|| {
                self.dso_undefined_generation += 1;
                Demand::default()
            })
            .dso = true;
    }
}
