use bald_input_archive::{lto_module_name, parse_archive, parse_archive_for_detection};
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;

#[test]
fn detection_keeps_member_data_and_names_without_registering_codegen_coordinates() {
    let mut archive = b"!<arch>\n".to_vec();
    archive.extend_from_slice(
        format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            "unit.o/", 0, 0, 0, "100644", 4
        )
        .as_bytes(),
    );
    archive.extend_from_slice(b"BC\xc0\xde");
    let storage = LinkStorage::new();
    let data = storage.retain(archive);
    let context = InputContext::new(&storage, Default::default(), false, false, None);
    let probe = parse_archive_for_detection(&context, "lib.a", data, false).unwrap();
    assert_eq!(probe[0].name, "lib.a(unit.o)");
    assert_eq!(probe[0].data, b"BC\xc0\xde");
    assert!(!storage.has_native_name(probe[0].name));
    let actual = parse_archive(&context, "lib.a", data, false).unwrap();
    assert_eq!(actual[0].name, probe[0].name);
    assert_eq!(actual[0].data, probe[0].data);
    assert!(storage.has_native_name(actual[0].name));
    assert_eq!(lto_module_name(actual[0].name, false), "lib.a(unit.o at 8)");
}
