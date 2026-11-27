use crate::retained_link_fixture::{ARCHES, RetainedLinks};
use crate::stub_reexport_reachability::{client_flags, document, library, referrer};
use crate::support::macho_tools;
use bald_test_support_macho::lld_pairs::LldPairs;
use bald_test_support_macho::macho::assert_success;
use bald_test_support_macho::macho::ld64;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::Command;

const REFERENCE: &str = ".data\n.globl _ref\n_ref: .quad _foo\n";

/// A TAPI v5 library for `<arch>-macos` installed as
/// `/usr/lib/libTest.dylib`, exporting `_foo`.
fn json_schema_library(arch: &str) -> Value {
    json!({"target_info": [{"target": format!("{arch}-macos")}],
        "install_names": [{"name": "/usr/lib/libTest.dylib"}],
        "exported_symbols": [{"data": {"global": ["_foo"]}}]})
}

/// A TAPI v5 JSON stub exporting `_foo` to arm64, allowing `Allowed` for
/// `client_targets`.
fn v5(t: &LldPairs, name: &str, targets: &[&str], client_targets: &[&str]) -> PathBuf {
    let json = serde_json::json!({"tapi_tbd_version": 5, "main_library": {
        "target_info": targets.iter().map(|t| serde_json::json!({"target": t, "min_deployment": "11.0"})).collect::<Vec<_>>(),
        "install_names": [{"name": "/v5"}],
        "allowable_clients": [{"targets": client_targets, "clients": ["Allowed"]}],
        "exported_symbols": [{"targets": ["arm64-macos"], "data": {"global": ["_foo"]}}]}});
    t.write(name, &json.to_string())
}

#[test]
fn client_restricted_libraries_admit_only_their_clients() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let obj = t.asm("arm64", REFERENCE);
    let yaml = t.stub(
        "allowable-clients:\n  - targets: [ arm64-macos ]\n    clients: [ Allowed ]\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _foo ]\n",
    );
    let old = t.write(
        "old.tbd",
        "--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx\ninstall-name: /old\nexports:\n  - archs: [ arm64 ]\n    \
         allowable-clients: [ Allowed ]\n    symbols: [ _foo ]\n...\n",
    );
    let v5 = v5(&t, "v5.tbd", &["arm64-macos"], &["arm64-macos"]);
    let provider = t.asm("arm64", ".text\n.globl _foo\n_foo: ret\n");
    let binary = t.path("clients.dylib");
    let built = Command::new(ld64())
        .args(["-arch", "arm64", "-platform_version", "macos", "13", "13", "-dylib", "-allowable_client", "Allowed"])
        .arg(&provider)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert_success(&built, "ld64.lld -allowable_client");
    for library in [&yaml, &old, &v5, &binary] {
        for reference in [false, true] {
            for (client, success) in [(None, false), (Some("Allowed"), true), (Some("Denied"), false)] {
                let mut flags = vec!["-dylib"];
                flags.extend(client.iter().flat_map(|client| ["-client_name", client]));
                t.link("arm64", reference, &[&obj, library], &flags, success);
            }
        }
    }
}

#[test]
fn client_lists_restrict_links_whatever_their_targets() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let obj = t.asm("arm64", REFERENCE);
    for target in ["arm64-macos", "x86_64-macos"] {
        for reversed in [false, true] {
            let mut fields = [format!("targets: [ {target} ]"), "clients: [ Allowed ]".to_owned()];
            if reversed {
                fields.reverse();
            }
            let yaml = t.stub(&format!(
                "allowable-clients:\n  - {}\n    {}\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _foo ]\n",
                fields[0], fields[1]
            ));
            let arch = target.split('-').next().unwrap();
            let old = t.write(
                "old.tbd",
                &format!(
                    "--- !tapi-tbd-v3\narchs: [ arm64, x86_64 ]\nplatform: macosx\ninstall-name: /old\nexports:\n  \
                     - archs: [ {arch} ]\n    allowable-clients: [ Allowed ]\n  - archs: [ arm64 ]\n    \
                     symbols: [ _foo ]\n...\n"
                ),
            );
            let v5 = v5(&t, "v5.tbd", &["arm64-macos", "x86_64-macos"], &[target]);
            for library in [&yaml, &old, &v5] {
                for reference in [true, false] {
                    for client in ["Allowed", "Denied"] {
                        let flags = ["-dylib", "-client_name", client];
                        t.link("arm64", reference, &[&obj, library], &flags, client == "Allowed");
                    }
                }
            }
        }
    }
}

/// A YAML client entry with empty `targets` applies to nothing; any entry
/// naming targets, even foreign ones, makes the library client-restricted,
/// with or without a YAML anchor on its install name.
#[test]
fn yaml_clients_ignore_empty_targets_and_keep_foreign_restrictions() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    for arch in ARCHES {
        let obj = referrer(&t, arch, "_foo");
        for anchored in [false, true] {
            for (clients, success) in [
                ("  - targets: []\n    clients: [ Other ]\n", true),
                (
                    "  - targets: []\n    clients: [ Allowed ]\n  - targets: [ arm64-ios ]\n    clients: [ Other ]\n",
                    false,
                ),
                ("  - targets: [ arm64-ios ]\n    clients: [ Allowed ]\n", true),
                ("  - targets: [ arm64-ios ]\n    clients: [ Other ]\n", false),
            ] {
                let mut text = format!(
                    "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /root\nexports:\n  \
                     - targets: [ {arch}-macos ]\n    symbols: [ _foo ]\nallowable-clients:\n{clients}...\n"
                );
                if anchored {
                    text = text.replace("install-name: /root", "install-name: &root /root");
                }
                t.check_stub(&text, &[&obj], &client_flags(arch), success, None);
            }
        }
    }
}

/// JSON `allowable_clients` entries with empty `targets` apply to nothing;
/// the others restrict the whole library whatever their targets. An
/// inlined re-exported library's own client list does not restrict its
/// parent's clients.
#[test]
fn json_clients_ignore_empty_targets_and_restrict_the_library() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    for arch in ARCHES {
        let obj = referrer(&t, arch, "_foo");
        let target = format!("{arch}-macos");
        for (clients, success) in [
            (json!([]), true),
            (json!([{"clients": ["Other"]}]), false),
            (json!([{"clients": ["Allowed"]}]), true),
            (json!([{"targets": [], "clients": ["Other"]}]), true),
            (json!([{"clients": ["Other"]}, {"targets": [], "clients": ["Allowed"]}]), false),
            (json!([{"targets": ["arm64-ios"], "clients": ["Other"]}]), false),
        ] {
            let mut root = library("/usr/lib/libRoot.dylib", &target, Some("_foo"));
            root["allowable_clients"] = clients;
            t.check_stub(&document(root, vec![]), &[&obj], &client_flags(arch), success, Some("not an allowed client"));
        }
        for selector in [json!([]), json!(["arm64-ios"]), Value::Null, json!([17])] {
            let mut root = library("/usr/lib/libRoot.dylib", &target, None);
            root["reexported_libraries"] = json!([{"names": ["/usr/lib/libChild.dylib"]}]);
            let mut child = library("/usr/lib/libChild.dylib", &target, Some("_foo"));
            child["allowable_clients"] = json!([{"targets": selector, "clients": ["Other"]}]);
            t.check_stub(&document(root, vec![child]), &[&obj], &client_flags(arch), true, None);
        }
    }
}

/// A valid JSON library restricted to client `Allowed` links only as that
/// client, also after a denied link.
#[test]
fn json_client_restriction_admits_only_its_client() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    for arch in ARCHES {
        let obj = referrer(&t, arch, "_foo");
        let mut root = json_schema_library(arch);
        root["allowable_clients"] = json!([{"clients": ["Allowed"]}]);
        let text = json!({"tapi_tbd_version": 5, "main_library": root}).to_string();
        for client in ["Allowed", "Denied", "Allowed"] {
            let mut flags = client_flags(arch);
            flags.truncate(flags.len() - 3);
            flags.extend(["-no_uuid", "-client_name", client]);
            t.check_stub(&text, &[&obj], &flags, client == "Allowed", None);
        }
    }
}
