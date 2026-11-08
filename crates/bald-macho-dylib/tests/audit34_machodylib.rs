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

/// A minimal arm64 MH_DYLIB: `flags`, then `commands` (each a complete
/// load command), then an export trie holding `_foo`.
fn binary_dylib(flags: u32, commands: &[Vec<u8>]) -> Vec<u8> {
    use bald_macho_types::{CPU_TYPE_ARM64, LC_DYLD_EXPORTS_TRIE, MH_DYLIB, MH_MAGIC_64};
    let trie = [0u8, 1, b'_', b'f', b'o', b'o', 0, 8, 2, 0, 42, 0];
    let mut body: Vec<u8> = commands.concat();
    let sizeofcmds = body.len() as u32 + 16;
    let trie_offset = 32 + sizeofcmds;
    for word in [LC_DYLD_EXPORTS_TRIE, 16, trie_offset, trie.len() as u32] {
        body.extend_from_slice(&word.to_le_bytes());
    }
    let mut bytes = Vec::new();
    for word in [MH_MAGIC_64, CPU_TYPE_ARM64 as u32, 0, MH_DYLIB, commands.len() as u32 + 1, sizeofcmds, flags, 0] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.extend_from_slice(&body);
    bytes.extend_from_slice(&trie);
    bytes
}

/// An LC_ID_DYLIB / LC_REEXPORT_DYLIB style command naming `name`.
fn dylib_command(cmd: u32, name: &str) -> Vec<u8> {
    let mut text = name.as_bytes().to_vec();
    text.push(0);
    text.resize(text.len().next_multiple_of(8), 0);
    let size = 24 + text.len() as u32;
    let mut bytes = Vec::new();
    for word in [cmd, size, 24, 2, 0x1_0000, 0x1_0000] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.extend_from_slice(&text);
    bytes
}

/// Severity: wrong-output (malformed input accepted, broken load command).
/// Input: hand-made binary dylib.
///
/// A dylib names itself with LC_ID_DYLIB; ld64.lld 23 (`DylibFile`
/// constructor) rejects one without it ("dylib missing LC_ID_DYLIB load
/// command"), as ld64 does. bald silently takes the path it was given on
/// the command line as the install name, so the client's LC_LOAD_DYLIB
/// records e.g. a relative build path that dyld cannot load.
/// `crates/bald-macho-dylib/src/lib.rs`, `parse_dylib_bytes_impl`
/// (`install_name` defaults to `name`).
#[test]
fn binary_dylib_without_id_command_is_rejected() {
    use bald_macho_dylib::parse_dylib_bytes;
    let bytes = binary_dylib(0, &[]);
    let parsed = parse_dylib_bytes("build/noid.dylib", &bytes, bald_macho_types::CPU_TYPE_ARM64, None);
    assert!(
        parsed.is_err(),
        "a dylib without LC_ID_DYLIB was accepted with install name {:?}",
        parsed.map(|dylib| dylib.install_name).unwrap_or_default()
    );
    // The control: the same image with an identity parses.
    let named = binary_dylib(0, &[dylib_command(bald_macho_types::LC_ID_DYLIB, "/usr/lib/libnamed.dylib")]);
    let named = parse_dylib_bytes("named", &named, bald_macho_types::CPU_TYPE_ARM64, None).unwrap();
    assert_eq!(named.install_name, "/usr/lib/libnamed.dylib");
}

/// Severity: wrong-output (binds through a re-export dyld does not follow).
/// Input: hand-made binary dylib.
///
/// MH_NO_REEXPORTED_DYLIBS promises that a dylib re-exports nothing:
/// ld64.lld 23 (`DylibFile::parseLoadCommands`) only follows
/// LC_REEXPORT_DYLIB when the flag is clear (ld64 refuses the
/// contradiction outright), and dyld skips the re-export search for such an
/// image. bald follows the LC_REEXPORT_DYLIB anyway, so a client binds the
/// sub-library's symbols through this dylib (where dyld will not find
/// them) instead of reporting them undefined.
/// `crates/bald-macho-dylib/src/lib.rs`, `parse_dylib_bytes_impl` (records
/// every LC_REEXPORT_DYLIB whatever the header flags).
#[test]
fn no_reexported_dylibs_flag_suppresses_reexports() {
    use bald_macho_dylib::parse_dylib_bytes;
    use bald_macho_types::{LC_ID_DYLIB, LC_REEXPORT_DYLIB, MH_NO_REEXPORTED_DYLIBS};
    let commands = [dylib_command(LC_ID_DYLIB, "/opt/libb.dylib"), dylib_command(LC_REEXPORT_DYLIB, "/opt/libc.dylib")];
    let control =
        parse_dylib_bytes("libb", &binary_dylib(0, &commands), bald_macho_types::CPU_TYPE_ARM64, None).unwrap();
    assert_eq!(control.reexported, ["/opt/libc.dylib"]);
    let flagged = binary_dylib(MH_NO_REEXPORTED_DYLIBS, &commands);
    let parsed = parse_dylib_bytes("libb", &flagged, bald_macho_types::CPU_TYPE_ARM64, None);
    assert!(
        parsed.as_ref().is_err() || parsed.as_ref().is_ok_and(|dylib| dylib.reexported.is_empty()),
        "MH_NO_REEXPORTED_DYLIBS dylib still re-exports {:?}",
        parsed.map(|dylib| dylib.reexported).unwrap_or_default()
    );
}
