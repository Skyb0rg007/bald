use bald_layout_script_regions::load_history;
use bald_script_symbol_types::snapshots::{LoadTracking, Overlay};

#[test]
fn lld_overlay_delta_stays_with_its_run_time_region() {
    let mut loads = LoadTracking::new(2, false);
    loads.previous = Some((Some(0), None));
    loads.last[1] = Some((0x100, 0x8000));
    loads.last[2] = Some((0x20000000, 0x8000000));
    let overlay = Overlay { group: Some(1), explicit_lma: true, ..Default::default() };
    assert_eq!(load_history(&loads, &overlay, (Some(0), None, Some(0)), (true, false), 6), Some((0x100, 0x8000)));
    assert_eq!(load_history(&loads, &overlay, (Some(1), None, Some(1)), (true, false), 3), None);
    loads.previous = Some((None, None));
    loads.last[0] = Some((0x100, 0x8000));
    assert_eq!(load_history(&loads, &overlay, (None, None, None), (true, false), 3), Some((0x100, 0x8000)));
    assert_eq!(load_history(&loads, &overlay, (Some(1), None, None), (true, false), 3), Some((0x100, 0x8000)));
    assert_eq!(load_history(&loads, &overlay, (Some(1), None, Some(1)), (true, false), 3), None);
}
