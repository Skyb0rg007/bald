use bald_layout_script_regions::RegionChecks;
use bald_script_symbol_types::snapshots::Region;

#[test]
fn overlay_spends_the_maximum_member_while_following_data_spends_more() {
    for lld in [false, true] {
        let mut region = Region {
            name: "RAM".into(),
            origin: 0x20000000,
            length: 6,
            cursor: 0x20000000,
        };
        let mut checks = RegionChecks::default();
        for (name, size) in [(b".one".as_slice(), 3), (b".two", 5), (b".three", 1)] {
            checks
                .place(&mut region, 0, name, (0x20000000, size), (true, true, lld))
                .unwrap();
            assert_eq!(region.cursor, 0x20000000 + if size == 3 { 3 } else { 5 });
        }
        checks
            .place(
                &mut region,
                0,
                b".data",
                (0x20000005, 1),
                (true, false, lld),
            )
            .unwrap();
        assert_eq!(region.cursor, 0x20000006);
        assert!(
            checks
                .finish_in(&[region], false, &Default::default())
                .is_ok()
        );
        let mut region = Region {
            name: "RAM".into(),
            origin: 0x20000000,
            length: 4,
            cursor: 0x20000000,
        };
        let mut checks = RegionChecks::default();
        checks
            .place(&mut region, 0, b".two", (0x20000000, 5), (true, true, lld))
            .unwrap();
        let error = checks
            .finish_in(&[region], false, &Default::default())
            .unwrap_err();
        assert!(error.to_string().contains(".two"));
    }
}
