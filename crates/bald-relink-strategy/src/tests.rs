use super::{Snapshot, Strategy};
use bald_input_cache_state::CacheHandles;
use bald_relink_cost::{Cost, History};
use std::path::PathBuf;

#[test]
fn execution_observations_exclude_separately_charged_inspection() {
    let cache = CacheHandles::new(None).commit();
    let mut strategy = Strategy {
        cache,
        path: Some(PathBuf::from("unused-policy")),
        history: Some(History::default()),
        started: Some(Snapshot::now()),
        execution: Cost { wall: 1, cpu: 1 },
        // An inspection covering the whole measured interval must leave no
        // execution charge, even if rounding makes it exceed that interval.
        inspection: Cost {
            wall: u64::MAX,
            cpu: u64::MAX,
        },
        before_null: None,
        rebound: None,
        work: 1,
        cold: false,
        capture_layout: false,
        recovery: false,
        fast: false,
        previous_fast: false,
        cold_inputs: None,
        opened: Default::default(),
    };
    strategy.linked(cache);
    assert_eq!(strategy.execution, Cost::default());
}
