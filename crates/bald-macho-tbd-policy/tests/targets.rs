use bald_macho_tbd_policy::{Yaml, target};

#[test]
fn exemptions_preserve_cpu_and_implicit_ownership() {
    for (wanted, candidate, name, implicit, expected) in [
        ("arm64-ios", "arm64-macos", "/usr/lib/system/libsystem_kernel.dylib", false, true),
        ("arm64-ios", "x86_64-macos", "/usr/lib/system/libsystem_kernel.dylib", false, false),
        ("arm64-ios", "arm64-macos", "/usr/lib/system/libsystem_other.dylib", true, false),
        ("arm64-maccatalyst", "arm64-macos", "/dep", false, false),
        ("arm64-maccatalyst", "arm64-macos", "/dep", true, true),
        ("arm64-maccatalyst", "arm64-ios", "/dep", true, false),
        ("arm64-maccatalyst", "x86_64-macos", "/dep", true, false),
    ] {
        assert_eq!(target(wanted, candidate, name, implicit), expected, "{wanted} {candidate} {name} {implicit}");
    }
}

#[test]
fn yaml_document_names_are_found_even_after_targets() {
    let text = "--- !tapi-tbd\ntargets: [arm64-ios]\ninstall-name: /root\n...\ntargets: [arm64-macos]\ninstall-name: /usr/lib/system/libsystem_kernel.dylib\n";
    let policy = Yaml::new(text, Some("arm64-ios"), false);
    assert!(policy.matches("[arm64-ios]", 0));
    assert!(policy.matches("[arm64-macos]", 1));
    assert!(!policy.matches("[x86_64-macos]", 1));
    assert!(!policy.matches("[arm64-macos]", 0));
}

#[test]
fn yaml_document_names_ignore_leading_blank_and_comment_lines() {
    // The parser skips blank records, so a leading comment does not open a
    // document of its own: `---` still starts document 0.
    let text =
        "# a comment\n\n--- !tapi-tbd\ntargets: [arm64-macos]\ninstall-name: /usr/lib/system/libsystem_kernel.dylib\n";
    let policy = Yaml::new(text, Some("arm64-ios"), false);
    assert!(policy.matches("[arm64-macos]", 0));
}
