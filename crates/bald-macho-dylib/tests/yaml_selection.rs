use bald_macho_dylib::{MachoDylib, parse_tbd_bytes, parse_tbd_metadata_bytes};
use std::path::Path;

fn parse(text: &str, metadata: bool) -> MachoDylib {
    if metadata {
        parse_tbd_metadata_bytes(Path::new("test.tbd"), text.as_bytes(), Some("arm64-macos"))
    } else {
        parse_tbd_bytes(
            Path::new("test.tbd"),
            text.as_bytes(),
            Some("arm64-macos"),
            &|_| true,
        )
    }
    .unwrap()
}

fn document(version: u8, name: &str, edges: &[&str]) -> String {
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
            text.push_str(&format!(
                "exports:\n  - archs: [ arm64 ]\n    re-exports: [ {} ]\n",
                edges.join(", ")
            ));
        }
    }
    text
}

#[test]
fn yaml_reexports_follow_root_edges_through_cycles_and_document_permutations() {
    for metadata in [false, true] {
        for version in [3, 4] {
            for reachable in [false, true] {
                for reverse in [false, true] {
                    let root =
                        document(version, "/root", if reachable { &["/child"] } else { &[] });
                    let child = document(version, "/child", &["/sibling", "/external"]);
                    let mut sibling =
                        document(version, "/sibling", &["/root", "/child", "/external"]);
                    sibling.push_str("exports:\n  - symbols: [ _bar ]\n");
                    let children = if reverse {
                        [sibling, child]
                    } else {
                        [child, sibling]
                    };
                    let parsed = parse(&format!("{root}{}{}", children[0], children[1]), metadata);
                    assert_eq!(
                        parsed.reexported,
                        if reachable { vec!["/external"] } else { vec![] }
                    );
                    assert_eq!(parsed.inlined.len(), 2);
                    assert!(
                        parsed
                            .inlined
                            .iter()
                            .all(|library| library.reexported == reachable)
                    );
                    assert_eq!(parsed.exports.len(), usize::from(!metadata));
                }
            }
        }
    }
}

#[test]
fn yaml_clients_ignore_empty_targets_but_keep_foreign_nonempty_targets_library_wide() {
    for metadata in [false, true] {
        for targets in ["[]", "[ x86_64-macos ]", "[ arm64-macos ]"] {
            let clients =
                format!("allowable-clients:\n  - targets: {targets}\n    clients: [ Allowed ]\n");
            let text = format!(
                "{}{clients}{}{clients}",
                document(4, "/root", &[]),
                document(4, "/child", &[])
            );
            let parsed = parse(&text, metadata);
            let active = targets != "[]";
            assert_eq!(
                parsed.allowable_clients,
                if active { vec!["Allowed"] } else { vec![] }
            );
            assert_eq!(parsed.inlined[0].allowable_clients, active);
        }
        let text = format!(
            "{}allowable-clients:\n  - targets: []\n    clients: [ out ]\n  - targets: [ x86_64-macos ]\n    clients: [ Other ]\n",
            document(4, "/root", &[])
        );
        assert_eq!(parse(&text, metadata).allowable_clients, vec!["Other"]);
    }
}

#[test]
fn inactive_yaml_children_do_not_publish_dependency_edges() {
    for metadata in [false, true] {
        let root = document(4, "/root", &["/child"]);
        let child = document(4, "/child", &["/missing"]).replace("arm64-macos", "x86_64-macos");
        let parsed = parse(&format!("{root}{child}"), metadata);
        assert_eq!(parsed.reexported, vec!["/child"]);
        assert!(parsed.inlined.is_empty());
    }
}

#[test]
fn yaml_properties_preserve_empty_target_client_suppression() {
    for metadata in [false, true] {
        for inline in [false, true] {
            let root = document(4, "/root", &[]);
            let clients = "allowable-clients:\n  - targets: []\n    clients: [ out ]\n";
            let text = if inline {
                format!("{root}{}{clients}", document(4, "/child", &[]))
            } else {
                format!("{root}{clients}")
            };
            for text in [text.clone(), text.replacen("/root", "&root /root", 1)] {
                let parsed = parse(&text, metadata);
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
            let clients = if field == "exports" {
                "allowable-clients"
            } else {
                "clients"
            };
            for suffix in ["", "--- !tapi-tbd\ninstall-name: /next\n"] {
                let text = format!(
                    "{}{field}:\n  - {clients}: [ out ]\n    targets: []\n{suffix}",
                    document(if field == "exports" { 3 } else { 4 }, "/root", &[])
                );
                let text = if field == "exports" {
                    text.replace("    targets: []", "    archs: []")
                } else {
                    text
                };
                for text in [text.clone(), text.replacen("/root", "&root /root", 1)] {
                    assert!(parse(&text, metadata).allowable_clients.is_empty());
                }
            }
        }
    }
}
