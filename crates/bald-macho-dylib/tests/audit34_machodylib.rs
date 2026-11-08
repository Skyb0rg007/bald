//! Audit 34 (round 2) text-stub regressions.

use bald_macho_dylib::parse_tbd_text;

/// Severity: wrong-output (accepts a device library in a simulator link).
/// Input: hand-written TAPI v3 stub.
///
/// TAPI v1-v3 stubs name a platform and bare architectures; TextAPI maps
/// `platform: ios` (or `tvos`, `watchos`) to the simulator only for the
/// Intel architectures, so `archs: [ arm64 ]` with `platform: ios` is an
/// iOS *device* library (`arm64-ios`). ld64.lld 23 refuses it in an
/// `-platform_version ios-simulator` link ("... is incompatible with arm64
/// (iOS Simulator14.0)"), as ld64 does ("building for iOS Simulator, but
/// linking in ... built for iOS"). bald accepts the stub and links its
/// symbols. `crates/bald-macho-tbd-syntax/src/lib.rs`, `matches_platform`
/// (drops `-simulator` from the requested platform whatever the
/// architecture), used by `bald_macho_tbd_policy::Yaml::platform`.
#[test]
fn legacy_device_platform_stub_is_rejected_for_arm64_simulator() {
    for platform in ["ios", "tvos", "watchos"] {
        let text = format!(
            "--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: {platform}\ninstall-name: /usr/local/lib/libt.dylib\n\
             exports:\n  - archs: [ arm64 ]\n    symbols: [ _foo ]\n...\n"
        );
        let target = format!("arm64-{platform}-simulator");
        let parsed = parse_tbd_text::<true>(&text, Some(&target), &|_| true);
        assert!(
            parsed.is_err(),
            "an arm64 `platform: {platform}` stub is a device library; {target} accepted it with exports {:?}",
            parsed.map(|dylib| dylib.exports).unwrap_or_default()
        );
        // The Intel simulator reading of the same stub stays accepted.
        let intel = text.replace("arm64", "x86_64");
        assert!(parse_tbd_text::<true>(&intel, Some(&format!("x86_64-{platform}-simulator")), &|_| true).is_ok());
    }
}
