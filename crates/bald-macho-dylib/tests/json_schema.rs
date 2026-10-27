use bald_macho_dylib::{parse_tbd_bytes, parse_tbd_metadata_bytes};
use serde_json::{Value, json};
use std::path::Path;

fn library(arch: &str, name: &str) -> Value {
    json!({"target_info": [{"target": format!("{arch}-macos")}], "install_names": [{"name": name}],
           "exported_symbols": [{"data": {"global": ["_foo"]}}]})
}
fn swap_targets(value: &mut Value, arch: &str) {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                if key == "target" && value == "arm64-macos" {
                    *value = json!(format!("{arch}-macos"));
                } else {
                    swap_targets(value, arch);
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                swap_targets(value, arch);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

#[test]
fn reference_backed_schema_matrix_covers_both_apis_and_unused_children() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/json_schema.json")).unwrap();
    for arch in ["arm64", "x86_64"] {
        for scope in ["main", "inlined", "excluded"] {
            for case in &cases {
                let mut root = json!({"tapi_tbd_version": 5, "main_library": library(arch, "/usr/lib/libTest.dylib")});
                if scope != "main" {
                    let child_arch = if scope == "excluded" {
                        if arch == "arm64" { "x86_64" } else { "arm64" }
                    } else {
                        arch
                    };
                    root["libraries"] = json!([library(child_arch, "/usr/lib/libChild.dylib")]);
                }
                let subject = if scope == "main" {
                    &mut root["main_library"]
                } else {
                    &mut root["libraries"][0]
                };
                let key = case["key"].as_str().unwrap();
                let mut value = case["value"].clone();
                if key == "target_info" {
                    let target_arch = if scope == "excluded" {
                        if arch == "arm64" { "x86_64" } else { "arm64" }
                    } else {
                        arch
                    };
                    swap_targets(&mut value, target_arch);
                }
                if matches!(key, "exported_symbols" | "reexported_symbols")
                    && value
                        .get("targets")
                        .is_some_and(|v| v == &json!(["x86_64-macos"]))
                {
                    value["targets"] = json!([format!(
                        "{}-macos",
                        if arch == "arm64" { "x86_64" } else { "arm64" }
                    )]);
                }
                if key == "install_names" && scope != "main" {
                    for record in value.as_array_mut().unwrap() {
                        if record
                            .get("name")
                            .is_some_and(|name| name == "/usr/lib/libTest.dylib")
                        {
                            record["name"] = json!("/usr/lib/libChild.dylib");
                        }
                    }
                }
                if case["append"].as_bool().unwrap() {
                    subject
                        .as_object_mut()
                        .unwrap()
                        .entry(key)
                        .or_insert_with(|| json!([]))
                        .as_array_mut()
                        .unwrap()
                        .push(value);
                } else {
                    subject[key] = value;
                }
                let text = serde_json::to_vec(&root).unwrap();
                let target = format!("{arch}-macos");
                for metadata in [false, true] {
                    let result = if metadata {
                        parse_tbd_metadata_bytes(Path::new("schema.tbd"), &text, Some(&target))
                    } else {
                        parse_tbd_bytes(Path::new("schema.tbd"), &text, Some(&target), &|_| true)
                    };
                    let label = format!("{} {arch} {scope} metadata={metadata}", case["label"]);
                    assert_eq!(
                        result.is_ok(),
                        case["accepted"].as_bool().unwrap(),
                        "{label}: {:?}",
                        result.as_ref().err()
                    );
                    if let Ok(library) = result {
                        assert_eq!(library.install_name, "/usr/lib/libTest.dylib", "{label}");
                        if !metadata {
                            assert!(library.exports.contains(&b"_foo".to_vec()), "{label}");
                        }
                        if key == "current_versions" || key == "compatibility_versions" {
                            let expected = if subject_version(case) {
                                0x20304
                            } else {
                                0x10000
                            };
                            let subject = if scope == "main" {
                                Some((library.current_version, library.compatibility_version))
                            } else {
                                library.inlined.first().map(|child| {
                                    (child.current_version, child.compatibility_version)
                                })
                            };
                            if let Some((current, compat)) = subject {
                                assert_eq!(
                                    if key == "current_versions" {
                                        current
                                    } else {
                                        compat
                                    },
                                    expected,
                                    "{label}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
fn subject_version(case: &Value) -> bool {
    case["value"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|record| record.get("version"))
        .is_some_and(|v| v == "2.3.4")
}
