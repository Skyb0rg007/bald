use crate::retained_link_fixture::{RetainedLinks, dependencies};
use crate::stub_reexport_reachability::referrer;
use crate::support::macho_tools;
use serde_json::{Value, json};

/// A TAPI v5 library for `<arch>-macos` installed as
/// `/usr/lib/libTest.dylib`, exporting `_foo`.
pub(crate) fn json_schema_library(arch: &str) -> Value {
    json!({"target_info": [{"target": format!("{arch}-macos")}],
        "install_names": [{"name": "/usr/lib/libTest.dylib"}],
        "exported_symbols": [{"data": {"global": ["_foo"]}}]})
}

/// A `target_info` record's `min_deployment` is validated only for a target
/// the reader recognizes: bald accepts and rejects a bad `abc` for exactly
/// the arches and platforms the reference does, with its diagnostic.
#[test]
fn json_deployment_is_validated_for_recognized_targets_only() {
    if !macho_tools() {
        return;
    }
    let arches = [
        "i386",
        "x86_64",
        "x86_64h",
        "armv4t",
        "armv6",
        "armv5",
        "armv7",
        "armv7s",
        "armv7k",
        "armv6m",
        "armv7m",
        "armv7em",
        "armv8m.main",
        "armv8m.base",
        "armv8.1m.main",
        "arm64",
        "arm64e",
        "arm64e.x1",
        "arm64_32",
        "riscv32",
        "bald_unknown_arch",
    ];
    let platforms = [
        "macos",
        "ios",
        "tvos",
        "watchos",
        "bridgeos",
        "maccatalyst",
        "ios-simulator",
        "tvos-simulator",
        "watchos-simulator",
        "driverkit",
        "xros",
        "xros-simulator",
        "<1>",
        "<4294967296>",
        "unknown",
        "<+1>",
        "<-1>",
        "<01>",
        "< 1>",
    ];
    let t = RetainedLinks::new();
    let obj = referrer(&t, "arm64", "_foo");
    let flags = [
        "-arch",
        "arm64",
        "-dylib",
        "-platform_version",
        "macos",
        "13",
        "13",
        "-install_name",
        "/consumer",
        "-no_uuid",
    ];
    let targets = arches.map(|arch| format!("{arch}-macos")).into_iter().chain(platforms.map(|p| format!("arm64-{p}")));
    for target in targets {
        let mut main = json_schema_library("arm64");
        main["target_info"].as_array_mut().unwrap().push(json!({"target": target, "min_deployment": "abc"}));
        let stub = t.write("provider.tbd", json!({"tapi_tbd_version": 5, "main_library": main}).to_string());
        let (output, reference) = t.link(true, &[&obj, &stub], &flags, "reference");
        let accepted = output.status.success();
        if !accepted {
            assert!(String::from_utf8_lossy(&output.stderr).contains("invalid min_deployment"), "{target}");
        }
        let (image, log) = t.compare(&[&obj, &stub], &flags, accepted);
        if accepted {
            assert_eq!(dependencies(&image), dependencies(&reference), "{target}");
        } else {
            assert!(log.contains("invalid min_deployment"), "{target}: {log}");
        }
    }
}
