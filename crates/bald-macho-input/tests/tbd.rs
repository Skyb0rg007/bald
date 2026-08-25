#[cfg(test)]
mod tbd_tests {
    use bald_macho_input::parse_tbd_text;

    #[test]
    fn v4_multi_doc_with_arch_filter() {
        let tbd = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos ]
install-name:    '/usr/lib/libSystem.B.dylib'
current-version: 1319
reexported-libraries:
  - targets:    [ x86_64-macos, arm64-macos ]
    libraries:  [ '/usr/lib/system/libsystem_c.dylib' ]
exports:
  - targets:  [ x86_64-macos, arm64-macos ]
    symbols:  [ _both, _also_both ]
  - targets:  [ arm64-macos ]
    symbols:  [ _arm_only ]
--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos ]
install-name:    '/usr/lib/system/libsystem_c.dylib'
exports:
  - targets:  [ x86_64-macos, arm64-macos ]
    symbols:  [ _printf,
                _malloc ]
...
"#;
        let d = parse_tbd_text::<true>(tbd, Some("x86_64"), &|_| true).unwrap();
        assert_eq!(d.install_name, "/usr/lib/libSystem.B.dylib");
        let has = |n: &str| d.exports.iter().any(|e| e == n.as_bytes());
        assert!(has("_both") && has("_also_both"));
        assert!(!has("_arm_only"), "arch filter failed");
        assert!(has("_printf") && has("_malloc"), "inlined reexport lost");
        assert!(
            d.reexported.is_empty(),
            "inlined reexport would be reparsed"
        );
    }

    #[test]
    fn external_reexport_is_left_for_the_driver() {
        let tbd = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos ]
install-name:    '/System/Library/Frameworks/Parent.framework/Parent'
reexported-libraries:
  - targets:    [ arm64-macos ]
    libraries:  [ '/System/Library/Frameworks/Child.framework/Child' ]
exports:
  - targets:    [ arm64-macos ]
    symbols:    [ _parent ]
...
"#;
        let d = parse_tbd_text::<true>(tbd, Some("arm64"), &|_| true).unwrap();
        assert_eq!(
            d.reexported,
            ["/System/Library/Frameworks/Child.framework/Child"]
        );
    }

    #[test]
    fn reexport_embedded_only_for_another_arch_is_left_for_the_driver() {
        let tbd = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos ]
install-name:    '/System/Library/Frameworks/Parent.framework/Parent'
reexported-libraries:
  - targets:    [ arm64-macos ]
    libraries:  [ '/System/Library/Frameworks/Child.framework/Child' ]
--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos ]
install-name:    '/System/Library/Frameworks/Child.framework/Child'
exports:
  - targets:    [ x86_64-macos ]
    symbols:    [ _child ]
...
"#;
        let d = parse_tbd_text::<true>(tbd, Some("arm64"), &|_| true).unwrap();
        assert_eq!(
            d.reexported,
            ["/System/Library/Frameworks/Child.framework/Child"]
        );
    }

    #[test]
    fn v3_archs_and_objc() {
        let tbd = r#"--- !tapi-tbd-v3
archs:           [ x86_64, arm64 ]
install-name:    /usr/lib/libobjc.A.dylib
exports:
  - archs:        [ x86_64, arm64 ]
    symbols:      [ _objc_msgSend ]
    objc-classes: [ NSObject ]
...
"#;
        let d = parse_tbd_text::<true>(tbd, Some("arm64"), &|_| true).unwrap();
        assert_eq!(d.install_name, "/usr/lib/libobjc.A.dylib");
        let has = |n: &str| d.exports.iter().any(|e| e == n.as_bytes());
        assert!(has("_objc_msgSend"));
        assert!(has("_OBJC_CLASS_$_NSObject") && has("_OBJC_METACLASS_$_NSObject"));
    }

    #[test]
    fn metadata_mode_skips_exports() {
        let tbd = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos ]
install-name:    '/usr/lib/libUnused.dylib'
exports:
  - targets:      [ arm64-macos ]
    symbols:      [ _unused ]
    objc-classes: [ Unused ]
...
"#;
        let d = parse_tbd_text::<false>(tbd, Some("arm64"), &|_| {
            panic!("metadata parser inspected an export")
        })
        .unwrap();
        assert_eq!(d.install_name, "/usr/lib/libUnused.dylib");
        assert!(d.exports.is_empty());
    }
}
