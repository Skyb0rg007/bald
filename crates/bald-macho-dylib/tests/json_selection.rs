use bald_macho_dylib::{MachoDylib, parse_tbd_bytes, parse_tbd_metadata_bytes};
use serde_json::{Value, json};
use std::path::Path;

fn parse(value: &Value, metadata: bool, arch: &str) -> MachoDylib {
    let bytes = serde_json::to_vec(value).unwrap();
    if metadata {
        parse_tbd_metadata_bytes(Path::new("test.tbd"), &bytes, Some(arch))
    } else {
        parse_tbd_bytes(Path::new("test.tbd"), &bytes, Some(arch), &|_| true)
    }
    .unwrap()
}
fn library(name: &str, target: &str) -> Value {
    json!({"target_info":[{"target":target}],"install_names":[{"name":name}]})
}
fn document(main: Value, libraries: Vec<Value>) -> Value {
    json!({"tapi_tbd_version":5,"main_library":main,"libraries":libraries})
}
#[test]
fn json_entry_selection_defaults_and_qualified_targets_cover_both_symbol_arrays() {
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-macos");
        let foreign = if arch == "arm64" {
            "x86_64-macos"
        } else {
            "arm64-macos"
        };
        for (targets, live) in [
            (None, true),
            (Some(json!(null)), true),
            (Some(json!(17)), true),
            (Some(json!(false)), true),
            (Some(json!({})), true),
            (Some(json!(target)), true),
            (Some(json!([])), false),
            (Some(json!([17])), true),
            (Some(json!([null])), true),
            (Some(json!([{}])), true),
            (Some(json!([target])), true),
            (Some(json!([foreign])), false),
            (Some(json!([arch])), false),
            (Some(json!([target, 17])), true),
            (Some(json!([foreign, 17])), true),
        ] {
            for array in ["exported_symbols", "reexported_symbols"] {
                for weak in [false, true] {
                    let mut main = library("/root", &target);
                    let mut entry = json!({"data":{if weak {"weak"} else {"global"}:["_foo"]}});
                    if let Some(targets) = &targets {
                        entry["targets"] = targets.clone();
                    }
                    main[array] = json!([entry]);
                    for metadata in [false, true] {
                        let parsed = parse(&document(main.clone(), vec![]), metadata, &target);
                        assert_eq!(
                            parsed.exports.len(),
                            usize::from(live && !metadata),
                            "{main}"
                        );
                        assert_eq!(
                            parsed.weak_exports.len(),
                            usize::from(live && weak),
                            "{main}"
                        );
                    }
                }
            }
        }
    }
}
#[test]
fn json_client_empty_targets_are_inactive_but_foreign_nonempty_remain_library_wide() {
    for metadata in [false, true] {
        for selector in [json!([]), json!(["x86_64-macos"]), json!(null), json!([17])] {
            let live = selector != json!([]);
            let mut main = library("/root", "arm64-macos");
            main["allowable_clients"] = json!([{"targets":selector,"clients":["Allowed"]}]);
            let mut child = library("/child", "arm64-macos");
            child["allowable_clients"] = main["allowable_clients"].clone();
            let parsed = parse(&document(main, vec![child]), metadata, "arm64-macos");
            assert_eq!(
                parsed.allowable_clients,
                if live { vec!["Allowed"] } else { vec![] }
            );
            assert_eq!(parsed.inlined[0].allowable_clients, live);
        }
    }
}
#[test]
fn json_reexport_ownership_uses_root_reachability_and_handles_cycles_and_permutations() {
    for metadata in [false, true] {
        for root_edge in [false, true] {
            for reverse in [false, true] {
                let mut main = library("/root", "arm64-macos");
                if root_edge {
                    main["reexported_libraries"] = json!([{"names":["/child"]}]);
                }
                let mut child = library("/child", "arm64-macos");
                child["reexported_libraries"] = json!([{"names":["/sibling","/external"]}]);
                let mut sibling = library("/sibling", "arm64-macos");
                sibling["reexported_libraries"] = json!([{"names":["/root","/child","/external"]}]);
                sibling["exported_symbols"] = json!([{"data":{"global":["_bar"]}}]);
                let mut libraries = vec![child, sibling];
                if reverse {
                    libraries.reverse();
                }
                let parsed = parse(&document(main, libraries), metadata, "arm64-macos");
                assert_eq!(
                    parsed.reexported,
                    if root_edge { vec!["/external"] } else { vec![] }
                );
                assert!(
                    parsed
                        .inlined
                        .iter()
                        .all(|library| library.reexported == root_edge)
                );
                assert_eq!(parsed.exports.len(), usize::from(!metadata));
            }
        }
    }
}

#[test]
fn malformed_child_is_validated_before_rejecting_the_root_architecture() {
    for metadata in [false, true] {
        let main = library("/root", "x86_64-macos");
        let mut child = library("/child", "x86_64-macos");
        child["exported_symbols"] = json!([{"data":{"global":[17]}}]);
        let bytes = serde_json::to_vec(&document(main, vec![child])).unwrap();
        let error = if metadata {
            parse_tbd_metadata_bytes(Path::new("test.tbd"), &bytes, Some("arm64-macos"))
        } else {
            parse_tbd_bytes(Path::new("test.tbd"), &bytes, Some("arm64-macos"), &|_| {
                true
            })
        }
        .err()
        .unwrap();
        let error = format!("{error:#}");
        assert!(error.contains("global"), "{error}");
        assert!(!error.contains("incompatible with architecture"), "{error}");
    }
}
