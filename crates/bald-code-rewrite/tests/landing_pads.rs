use bald_code_rewrite::{Kind, LandingPads};
use std::sync::OnceLock;

#[test]
fn observations_preserve_raw_bytes_and_short_sources_keep_their_bytes() {
    let pad = [0xf3, 0x0f, 0x1e, 0xfa];
    let nop = [0x0f, 0x1f, 0x40, 0];
    let mut image = [pad, pad, [0x90; 4]].concat();
    let rewrite = LandingPads {
        sites: vec![(0, true), (4, false), (8, true)],
        kind: Kind::X64,
        observed: OnceLock::new(),
    };
    rewrite.apply(&mut image).unwrap();
    assert_eq!(image, [nop, pad, [0x90; 4]].concat());
    assert_eq!(rewrite.observed.get().unwrap(), &[pad, pad, [0x90; 4]]);
    assert!(rewrite.apply(&mut image).is_none());
}

#[test]
fn overlapping_groups_observe_the_same_unmodified_instruction() {
    let parent = LandingPads {
        sites: vec![(0, true)],
        kind: Kind::X64,
        observed: OnceLock::new(),
    };
    let alias = LandingPads {
        sites: vec![(1, true)],
        kind: Kind::X64,
        observed: OnceLock::new(),
    };
    let mut image = [0xf3, 0x0f, 0x1e, 0xfa, 0xc3];
    parent.observe(&image).unwrap();
    alias.observe(&image).unwrap();
    parent.apply_observed(&mut image).unwrap();
    alias.apply_observed(&mut image).unwrap();
    assert_eq!(alias.observed.get().unwrap(), &[[0x0f, 0x1e, 0xfa, 0xc3]]);
    assert_eq!(image, [0x0f, 0x1f, 0x40, 0, 0xc3]);
}
