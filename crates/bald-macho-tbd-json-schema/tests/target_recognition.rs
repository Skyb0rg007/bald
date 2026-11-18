use bald_macho_tbd_json_schema::{validate, validate_library_for_arch};
use serde_json::{Value, json};

fn library(targets: Vec<Value>) -> Value {
    json!({
        "target_info": targets,
        "install_names": [{"name": "/usr/lib/libProbe.dylib"}]
    })
}

fn invalid_deployment(error: anyhow::Error) {
    assert!(error.to_string().contains("invalid min_deployment"), "{error:#}");
}

#[test]
fn extended_arch_deployment_is_checked_before_target_selection() {
    for ordinary in ["arm64-macos", "x86_64-macos"] {
        for reversed in [false, true] {
            let mut targets = vec![
                json!({"target": ordinary, "min_deployment": "13.0"}),
                json!({"target": "arm64e.x1-macos", "min_deployment": "abc"}),
            ];
            if reversed {
                targets.reverse();
            }
            let subject = library(targets);
            // A matching first entry or an entirely foreign target cannot
            // bypass validation of a recognized architecture's version.
            for requested in ["arm64", "arm64-macos", "x86_64", "x86_64-macos"] {
                invalid_deployment(validate_library_for_arch(&subject, Some(requested)).unwrap_err());
            }
        }
    }
}

#[test]
fn extended_arch_deployment_is_checked_in_main_and_excluded_libraries() {
    let bad = library(vec![json!({"target": "arm64e.x1-macos", "min_deployment": "abc"})]);
    let arm64 = library(vec![json!({"target": "arm64-macos"})]);
    let x64 = library(vec![json!({"target": "x86_64-macos"})]);
    for root in [
        json!({"tapi_tbd_version": 5, "main_library": bad}),
        json!({"tapi_tbd_version": 5, "main_library": arm64, "libraries": [bad]}),
        json!({"tapi_tbd_version": 5, "main_library": x64, "libraries": [bad]}),
    ] {
        invalid_deployment(validate(&root).unwrap_err());
    }
}

#[test]
fn valid_extended_arch_selects_arm64_without_erasing_platform_or_cpu() {
    for version in ["0", "13", "13.0", "13.0.1"] {
        let subject = library(vec![json!({"target": "arm64e.x1-macos", "min_deployment": version})]);
        validate(&json!({"tapi_tbd_version": 5, "main_library": subject})).unwrap();
        for requested in ["arm64", "arm64-macos"] {
            assert!(validate_library_for_arch(&subject, Some(requested)).unwrap(), "{requested} {version}");
        }
        for requested in ["arm64-ios", "x86_64-macos"] {
            assert!(!validate_library_for_arch(&subject, Some(requested)).unwrap(), "{requested} {version}");
        }
    }
}

#[test]
fn unknown_arch_still_skips_deployment_without_selecting_the_library() {
    let unknown = json!({"target": "bald_unknown_arch-macos", "min_deployment": "abc"});
    let foreign = library(vec![unknown.clone()]);
    validate(&json!({"tapi_tbd_version": 5, "main_library": foreign})).unwrap();
    assert!(!validate_library_for_arch(&foreign, Some("arm64-macos")).unwrap());
    for reversed in [false, true] {
        let mut targets = vec![json!({"target": "arm64-macos"}), unknown.clone()];
        if reversed {
            targets.reverse();
        }
        let subject = library(targets);
        validate(&json!({"tapi_tbd_version": 5, "main_library": subject})).unwrap();
        assert!(validate_library_for_arch(&subject, Some("arm64-macos")).unwrap());
        assert!(!validate_library_for_arch(&subject, Some("x86_64-macos")).unwrap());
    }
}
