use bald_macho_dylib::{MachoDylib, parse_tbd_bytes, parse_tbd_metadata_bytes};
use serde_json::{Value, json};
use std::path::Path;

fn parse(bytes: &[u8], metadata: bool, arch: &str) -> MachoDylib {
    if metadata {
        parse_tbd_metadata_bytes(Path::new("test.tbd"), bytes, Some(arch))
    } else {
        parse_tbd_bytes(Path::new("test.tbd"), bytes, Some(arch), &|_| true)
    }
    .unwrap()
}
fn yaml(text: &str, metadata: bool) -> MachoDylib {
    parse(text.as_bytes(), metadata, "arm64-macos")
}
fn library(name: &str, target: &str) -> Value {
    json!({"target_info":[{"target":target}],"install_names":[{"name":name}]})
}
fn document(main: Value, libraries: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({"tapi_tbd_version":5,"main_library":main,"libraries":libraries})).unwrap()
}
fn yaml_document(version: u8, name: &str, edges: &[&str]) -> String {
    let header = if version == 4 {
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]"
    } else {
        "--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx"
    };
    let mut text = format!("{header}\ninstall-name: {name}\n");
    if !edges.is_empty() {
        if version == 4 {
            text.push_str(&format!(
                "reexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ {} ]\n",
                edges.join(", ")
            ));
        } else {
            text.push_str(&format!("exports:\n  - archs: [ arm64 ]\n    re-exports: [ {} ]\n", edges.join(", ")));
        }
    }
    text
}

#[test]
fn json_entry_selection_defaults_and_qualified_targets_cover_both_symbol_arrays() {
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-macos");
        let foreign = if arch == "arm64" { "x86_64-macos" } else { "arm64-macos" };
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
                        assert_eq!(parsed.exports.len(), usize::from(live && !metadata), "{main}");
                        assert_eq!(parsed.weak_exports.len(), usize::from(live && weak), "{main}");
                    }
                }
            }
        }
    }
}

#[test]
fn reexports_follow_root_edges_through_cycles_and_document_permutations() {
    for reachable in [false, true] {
        for reverse in [false, true] {
            let mut main = library("/root", "arm64-macos");
            if reachable {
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
            let mut documents = vec![document(main, libraries)];
            for version in [3, 4] {
                let root = yaml_document(version, "/root", if reachable { &["/child"] } else { &[] });
                let child = yaml_document(version, "/child", &["/sibling", "/external"]);
                let mut sibling = yaml_document(version, "/sibling", &["/root", "/child", "/external"]);
                sibling.push_str("exports:\n  - symbols: [ _bar ]\n");
                let children = if reverse { [sibling, child] } else { [child, sibling] };
                documents.push(format!("{root}{}{}", children[0], children[1]).into_bytes());
            }
            for bytes in &documents {
                for metadata in [false, true] {
                    let parsed = parse(bytes, metadata, "arm64-macos");
                    assert_eq!(parsed.reexported, if reachable { vec!["/external"] } else { vec![] });
                    assert_eq!(parsed.inlined.len(), 2);
                    assert!(parsed.inlined.iter().all(|library| library.reexported == reachable));
                    assert_eq!(parsed.exports.len(), usize::from(!metadata));
                }
            }
        }
    }
}

#[test]
fn clients_ignore_empty_targets_but_keep_foreign_nonempty_targets_library_wide() {
    let mut documents = Vec::new();
    for selector in [json!([]), json!(["x86_64-macos"]), json!(null), json!([17])] {
        let live = selector != json!([]);
        let mut main = library("/root", "arm64-macos");
        main["allowable_clients"] = json!([{"targets":selector,"clients":["Allowed"]}]);
        let mut child = library("/child", "arm64-macos");
        child["allowable_clients"] = main["allowable_clients"].clone();
        documents.push((document(main, vec![child]), live));
    }
    for targets in ["[]", "[ x86_64-macos ]", "[ arm64-macos ]"] {
        let clients = format!("allowable-clients:\n  - targets: {targets}\n    clients: [ Allowed ]\n");
        let text = format!("{}{clients}{}{clients}", yaml_document(4, "/root", &[]), yaml_document(4, "/child", &[]));
        documents.push((text.into_bytes(), targets != "[]"));
    }
    for metadata in [false, true] {
        for (bytes, live) in &documents {
            let parsed = parse(bytes, metadata, "arm64-macos");
            assert_eq!(parsed.allowable_clients, if *live { vec!["Allowed"] } else { vec![] });
            assert_eq!(parsed.inlined[0].allowable_clients, *live);
        }
        let text = format!(
            "{}allowable-clients:\n  - targets: []\n    clients: [ out ]\n  - targets: [ x86_64-macos ]\n    clients: [ Other ]\n",
            yaml_document(4, "/root", &[])
        );
        assert_eq!(yaml(&text, metadata).allowable_clients, vec!["Other"]);
    }
}

#[test]
fn malformed_child_is_validated_before_rejecting_the_root_architecture() {
    for metadata in [false, true] {
        let main = library("/root", "x86_64-macos");
        let mut child = library("/child", "x86_64-macos");
        child["exported_symbols"] = json!([{"data":{"global":[17]}}]);
        let bytes = document(main, vec![child]);
        let error = if metadata {
            parse_tbd_metadata_bytes(Path::new("test.tbd"), &bytes, Some("arm64-macos"))
        } else {
            parse_tbd_bytes(Path::new("test.tbd"), &bytes, Some("arm64-macos"), &|_| true)
        }
        .err()
        .unwrap();
        let error = format!("{error:#}");
        assert!(error.contains("global"), "{error}");
        assert!(!error.contains("incompatible with architecture"), "{error}");
    }
}

#[test]
fn inactive_yaml_children_do_not_publish_dependency_edges() {
    for metadata in [false, true] {
        let root = yaml_document(4, "/root", &["/child"]);
        let child = yaml_document(4, "/child", &["/missing"]).replace("arm64-macos", "x86_64-macos");
        let parsed = yaml(&format!("{root}{child}"), metadata);
        assert_eq!(parsed.reexported, vec!["/child"]);
        assert!(parsed.inlined.is_empty());
    }
}

#[test]
fn yaml_properties_preserve_empty_target_client_suppression() {
    for metadata in [false, true] {
        for inline in [false, true] {
            let root = yaml_document(4, "/root", &[]);
            let clients = "allowable-clients:\n  - targets: []\n    clients: [ out ]\n";
            let text = if inline {
                format!("{root}{}{clients}", yaml_document(4, "/child", &[]))
            } else {
                format!("{root}{clients}")
            };
            for text in [text.clone(), text.replacen("/root", "&root /root", 1)] {
                let parsed = yaml(&text, metadata);
                assert!(parsed.allowable_clients.is_empty());
                if inline {
                    assert!(!parsed.inlined[0].allowable_clients);
                }
            }
        }
    }
}

#[test]
fn yaml_client_targets_can_follow_the_client_list() {
    for metadata in [false, true] {
        for field in ["allowable-clients", "exports"] {
            let clients = if field == "exports" { "allowable-clients" } else { "clients" };
            for suffix in ["", "--- !tapi-tbd\ninstall-name: /next\n"] {
                let text = format!(
                    "{}{field}:\n  - {clients}: [ out ]\n    targets: []\n{suffix}",
                    yaml_document(if field == "exports" { 3 } else { 4 }, "/root", &[])
                );
                let text = if field == "exports" { text.replace("    targets: []", "    archs: []") } else { text };
                for text in [text.clone(), text.replacen("/root", "&root /root", 1)] {
                    assert!(yaml(&text, metadata).allowable_clients.is_empty());
                }
            }
        }
    }
}
