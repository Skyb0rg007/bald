#![cfg(target_os = "linux")]
//! Re-exported libraries found through a stub's rpaths, `-L` and `-F`
//! basenames, and text stubs' key checks, by bald and ld64.lld.

use crate::support::macho_tools;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
use serde_json::json;
use std::path::PathBuf;

const FLAGS: [&str; 7] = ["-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-dylib"];

fn linkers(t: &AsmLinks) -> [PathBuf; 2] {
    [reference_lld_path(Flavor::Ld64Lld), t.bald("ld64.lld")]
}

/// A TAPI v5 stub at `path` installed as `install`.
fn stub(t: &AsmLinks, path: &str, install: &str, exports: &[&str], reexports: &[&str], rpaths: &[&str]) {
    let mut library = json!({
        "target_info": [{"target": "x86_64-macos", "min_deployment": "11.0"}],
        "install_names": [{"name": install}],
        "exported_symbols": [{"text": {"global": exports}}],
    });
    if !reexports.is_empty() {
        library["reexported_libraries"] = json!([{"names": reexports}]);
    }
    if !rpaths.is_empty() {
        library["rpaths"] = json!([
            {"targets": ["arm64-macos"], "paths": ["/wrong-architecture"]},
            {"targets": ["x86_64-macos"], "paths": rpaths},
        ]);
    }
    std::fs::create_dir_all(t.path(path).parent().unwrap()).unwrap();
    t.write(path, &json!({"tapi_tbd_version": 5, "main_library": library}).to_string());
}

#[test]
fn reexports_resolve_through_rpaths_and_basename_search() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let obj = t.obj_for("entry", "x86_64-apple-macosx11.0", &[], ".text\n.globl _entry\n_entry: ret\n");
    let inputs = ["-u", "_selected", obj.as_str(), "libA.tbd"];
    stub(&t, "rpath-only/libB.tbd", "@rpath/libB.dylib", &["_selected"], &[], &[]);
    let rpath = t.path("rpath-only");
    stub(&t, "libA.tbd", "/usr/local/lib/libA.dylib", &[], &["@rpath/libB.dylib"], &[rpath.to_str().unwrap()]);
    for linker in linkers(&t) {
        t.link_to_ok(&linker, "rpath.dylib", &[&FLAGS[..], &inputs].concat(), false);
    }
    // Re-exported absolute install names first search by basename in -L.
    stub(&t, "libraries/libC.tbd", "/missing/libC.dylib", &["_selected"], &[], &[]);
    stub(&t, "libA.tbd", "/usr/local/lib/libA.dylib", &[], &["/missing/libC.dylib"], &[]);
    let libraries = format!("-L{}", t.path("libraries").display());
    for linker in linkers(&t) {
        t.link_to_ok(&linker, "library.dylib", &[&FLAGS[..], &[libraries.as_str()], &inputs].concat(), false);
    }
    // Framework install names use the framework basename in -F too.
    let install = "/missing/Foo.framework/Versions/A/Foo";
    stub(&t, "frameworks/Foo.framework/Versions/A/Foo.tbd", install, &["_selected"], &[], &[]);
    stub(&t, "libA.tbd", "/usr/local/lib/libA.dylib", &[], &[install], &[]);
    let frameworks = format!("-F{}", t.path("frameworks").display());
    for linker in linkers(&t) {
        t.link_to_ok(&linker, "framework.dylib", &[&FLAGS[..], &[frameworks.as_str()], &inputs].concat(), false);
    }
}

#[test]
fn yaml_stubs_reject_unknown_and_version_inappropriate_keys() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let obj = t.obj_for("entry", "x86_64-apple-macosx11.0", &[], ".text\n.globl _entry\n_entry: ret\n");
    for field in ["unknown-key: 1", "exports:\n  - archs: [ x86_64 ]\n    objc-eh-types: [ Missing ]"] {
        t.write(
            "bad.tbd",
            &format!(
                "--- !tapi-tbd-v2\narchs: [ x86_64 ]\nplatform: macosx\ninstall-name: /usr/lib/bad.dylib\n{field}\n...\n"
            ),
        );
        for linker in linkers(&t) {
            let output = t.link_to(&linker, "bad.dylib", &[&FLAGS[..], &[obj.as_str(), "bad.tbd"]].concat(), false);
            let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
            assert!(!output.status.success(), "{linker:?} {field}");
            assert!(stderr.contains("unknown key"), "{linker:?} {field}:\n{stderr}");
        }
    }
}
