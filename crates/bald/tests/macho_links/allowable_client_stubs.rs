use crate::support::macho_tools;
use bald_test_support_macho::lld_pairs::LldPairs;
use bald_test_support_macho::macho::assert_success;
use bald_test_support_macho::macho::ld64;
use std::path::PathBuf;
use std::process::Command;

const REFERENCE: &str = ".data\n.globl _ref\n_ref: .quad _foo\n";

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
