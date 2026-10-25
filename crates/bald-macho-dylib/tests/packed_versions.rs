use bald_macho_dylib::parse_tbd_text;

fn check<const EXPORTS: bool>() {
    for key in ["current-version", "compatibility-version"] {
        for inline in [false, true] {
            for version in [
                "+1.2", "1. 2", "1.2. 3", "1.256", "1.2.256", "65536", "1..2",
            ] {
                let prefix = if inline {
                    "install-name: /root\n--- !tapi-tbd\n"
                } else {
                    ""
                };
                let text =
                    format!("--- !tapi-tbd\n{prefix}install-name: /library\n{key}: {version}\n");
                assert!(
                    parse_tbd_text::<EXPORTS>(&text, Some("arm64"), &|_| true).is_err(),
                    "accepted {key}={version}, inline={inline}"
                );
            }
            for (version, expected) in [("0", 0), ("2.3.4", 0x20304), ("65535.255.255", u32::MAX)] {
                let prefix = if inline {
                    "install-name: /root\n--- !tapi-tbd\n"
                } else {
                    ""
                };
                let text =
                    format!("--- !tapi-tbd\n{prefix}install-name: /library\n{key}: {version}\n");
                let lib = parse_tbd_text::<EXPORTS>(&text, Some("arm64"), &|_| true).unwrap();
                let (current, compat) = if inline {
                    (
                        lib.inlined[0].current_version,
                        lib.inlined[0].compatibility_version,
                    )
                } else {
                    (lib.current_version, lib.compatibility_version)
                };
                assert_eq!(
                    if key == "current-version" {
                        current
                    } else {
                        compat
                    },
                    expected
                );
            }
        }
    }
}
#[test]
fn yaml_versions_validate_every_document_and_both_routes() {
    check::<true>();
    check::<false>();
}

#[test]
fn json_versions_share_strict_component_syntax() {
    for version in ["+1.2", "1. 2", "1.256", "2.3.4"] {
        let text = format!(
            r#"{{"tapi_tbd_version":5,"main_library":{{"target_info":[{{"target":"arm64-macos"}}],"install_names":[{{"name":"/library"}}],"current_versions":[{{"version":"{version}"}}]}}}}"#
        );
        assert_eq!(
            parse_tbd_text::<true>(&text, Some("arm64-macos"), &|_| true).is_ok(),
            version == "2.3.4"
        );
        assert_eq!(
            parse_tbd_text::<false>(&text, Some("arm64-macos"), &|_| true).is_ok(),
            version == "2.3.4"
        );
    }
}
