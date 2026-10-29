use bald_pe_section_icf::IcfOptions;
#[test]
fn full_values_change_fold_policy_and_empty_values_keep_legacy_identity() {
    let ordinary = IcfOptions::default();
    assert_eq!(
        ordinary.policy(),
        format!(
            "{:?}|{:?}|{}|{:?}",
            ordinary.mode, ordinary.exports, ordinary.export_all, ordinary.filter
        )
        .into_bytes()
    );
    let first = IcfOptions {
        command_absolute_values: &[0x140002000, 0x140002000],
        ..IcfOptions::default()
    };
    let second = IcfOptions {
        command_absolute_values: &[0x140002000, 0x240002000],
        ..IcfOptions::default()
    };
    assert_ne!(first.policy(), second.policy());
    assert_ne!(ordinary.policy(), first.policy());
}
