use bald_macho_dylib::{parse_tbd_metadata_bytes, parse_tbd_text};
use std::path::Path;

#[test]
fn yaml_keys_obey_version_and_mapping_context_on_both_read_routes() {
    for version in 1..=4 {
        let header = match version {
            1 => "---\n".to_owned(),
            4 => "--- !tapi-tbd\ntbd-version: 4\n".to_owned(),
            n => format!("--- !tapi-tbd-v{n}\n"),
        };
        let (target_key, targets) = if version == 4 {
            ("targets", "x86_64-macos")
        } else {
            ("archs", "x86_64")
        };
        let platform = if version < 4 { "platform: macos\n" } else { "" };
        for properties in [false, true] {
            let install = if properties {
                "&name libA.dylib"
            } else {
                "libA.dylib"
            };
            let base =
                format!("{header}{target_key}: [ {targets} ]\n{platform}install-name: {install}\n");
            for (key, valid) in [
                ("symbols", true),
                ("objc-eh-types", version >= 3),
                ("weak-symbols", version == 4),
                ("weak-def-symbols", version < 4),
                ("typo", false),
            ] {
                // Foreign target entries must still undergo schema validation.
                let text = format!(
                    "{base}exports:\n  - {target_key}: [ arm64{} ]\n    {key}: [ _x ]\n",
                    if version == 4 { "-macos" } else { "" }
                );
                for metadata in [false, true] {
                    let result = if metadata {
                        parse_tbd_metadata_bytes(
                            Path::new("stub"),
                            text.as_bytes(),
                            Some("x86_64-macos"),
                        )
                    } else {
                        parse_tbd_text::<true>(&text, Some("x86_64-macos"), &|_| true)
                    };
                    assert_eq!(
                        result.is_ok(),
                        valid,
                        "v{version} properties={properties} metadata={metadata} key={key}: {}",
                        result.err().map(|e| e.to_string()).unwrap_or_default()
                    );
                }
            }
            for key in ["typo", "objc-eh-types"] {
                let text = format!("{base}{key}: []\n");
                assert!(parse_tbd_text::<true>(&text, None, &|_| true).is_err());
            }
        }
    }
}
