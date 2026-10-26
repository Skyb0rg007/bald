use bald_script_name::Name;

#[test]
fn text_and_raw_persist_without_identity_collisions() {
    for bytes in [
        b"ordinary".as_slice(),
        b"raw_\xff",
        b"raw_\xc3",
        "raw_�".as_bytes(),
    ] {
        let name: Name = bytes.into();
        let encoded = serde_json::to_vec(&name).unwrap();
        assert_eq!(serde_json::from_slice::<Name>(&encoded).unwrap(), name);
        if let Ok(text) = std::str::from_utf8(bytes) {
            assert_eq!(encoded, serde_json::to_vec(text).unwrap());
            assert_eq!(format!("{name:?}"), format!("{text:?}"));
        }
    }
}
