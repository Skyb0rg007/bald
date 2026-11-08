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

#[test]
fn gnu_identity_ignores_pdb_module_paths_but_keeps_the_recorded_pdb_path() {
    let mut opts = PeOptions {
        gnu_ld: true,
        pdb_path: Some("app.pdb".into()),
        pdb_names: Some(vec![("/one/m.o".into(), "/one/m.o".into())]),
        ..PeOptions::default()
    };
    let before = bald_pe_guid_policy::fingerprint(&opts);
    opts.pdb_names = Some(vec![("/two/deeper/m.o".into(), "/two/deeper/m.o".into())]);
    assert_eq!(before, bald_pe_guid_policy::fingerprint(&opts));
    opts.pdb_path = Some("other.pdb".into());
    assert_ne!(before, bald_pe_guid_policy::fingerprint(&opts));
    opts.gnu_ld = false;
    let before = bald_pe_guid_policy::fingerprint(&opts);
    opts.pdb_names = None;
    assert_ne!(before, bald_pe_guid_policy::fingerprint(&opts));
}
