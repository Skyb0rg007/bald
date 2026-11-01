use bald_pe_guid_policy::fingerprint;
use bald_pe_write_plan::PeOptions;
#[test]
fn values_with_equal_coff_low_words_have_distinct_image_policies() {
    let mut opts = PeOptions { command_absolute_values: vec![0x140002000], ..PeOptions::default() };
    let first = fingerprint(&opts);
    opts.command_absolute_values[0] = 0x240002000;
    assert_ne!(first, fingerprint(&opts));
    opts.command_absolute_values[0] = u64::MAX;
    assert_ne!(first, fingerprint(&opts));
}

#[test]
fn output_directory_does_not_change_debug_identity() {
    let mut opts =
        PeOptions { type_server_dir: Some("live".into()), pdb_path: Some("prog.pdb".into()), ..PeOptions::default() };
    let first = fingerprint(&opts);
    opts.type_server_dir = Some("scratch".into());
    assert_eq!(first, fingerprint(&opts));
    opts.pdb_path = Some("different.pdb".into());
    assert_ne!(first, fingerprint(&opts));
}
