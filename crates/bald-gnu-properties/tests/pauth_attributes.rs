use bald_gnu_properties::aarch64_attributes;
use bald_gnu_property_metadata::pauth::{self, CoreInfo};
use bald_layout_records::GnuProperty;

#[test]
fn output_attributes_include_required_pauth_without_changing_architectural_features() {
    for big in [false, true] {
        let features = GnuProperty::new(0xc0000000, 7);
        let ordinary = aarch64_attributes(&[features], big);
        assert_eq!(pauth::attributes(&ordinary, big).unwrap(), None);
        for core in [
            CoreInfo {
                platform: 0x1234_5678_9abc_def0,
                version: 0xfedc_ba98_7654_3210,
            },
            CoreInfo {
                platform: 0,
                version: 0,
            },
        ] {
            let out = aarch64_attributes(&[features, core.property()], big);
            assert!(out.starts_with(&ordinary));
            let decoded = pauth::attributes(&out, big).unwrap();
            assert_eq!(pauth::reconcile(Some(core), decoded).unwrap(), Some(core));
        }
    }
}
