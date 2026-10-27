use bald_args_macho::MachoArgs;
use bald_macho_driver_ld64::validate_clients;
use bald_macho_dylib::{MachoDylib, parse_tbd_bytes};
use std::path::Path;

#[test]
fn install_name_parent_and_sibling_exemptions_preserve_restrictions() {
    let mut args = MachoArgs::default();
    let library = MachoDylib {
        install_name: "/restricted".into(),
        parent_umbrella: "System".into(),
        allowable_clients: vec!["Foo".into()],
        ..MachoDylib::default()
    };
    let libraries = [library];
    let output = Path::new("b.out");
    assert!(validate_clients(&args, output, None, &libraries).is_err());
    assert!(validate_clients(&args, output, Some("/x/libFoo.dylib"), &libraries).is_ok());
    assert!(validate_clients(&args, output, Some("/System.framework/System"), &libraries).is_ok());
    args.umbrella = Some("System".into());
    assert!(validate_clients(&args, output, None, &libraries).is_ok());
    args.umbrella = Some("Other".into());
    assert!(validate_clients(&args, output, None, &libraries).is_err());
}

#[test]
fn parent_metadata_agrees_on_streaming_and_property_routes() {
    for properties in [false, true] {
        for (header, parent) in [
            (
                "--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx",
                "parent-umbrella: System",
            ),
            (
                "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]",
                "parent-umbrella:\n  - targets: [ x86_64-macos ]\n    umbrella: Wrong\n  - targets: [ arm64-macos ]\n    umbrella: System",
            ),
        ] {
            let text = format!(
                "{header}\ninstall-name: {} /restricted\n{parent}\n...\n",
                if properties { "&name" } else { "" }
            );
            let dylib = parse_tbd_bytes(
                Path::new("test.tbd"),
                text.as_bytes(),
                Some("arm64-macos"),
                &|_| true,
            )
            .unwrap();
            assert_eq!(dylib.parent_umbrella, "System", "{text}");
        }
    }
}
