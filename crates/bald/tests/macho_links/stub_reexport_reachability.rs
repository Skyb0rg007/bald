use crate::retained_link_fixture::{ARCHES, RetainedLinks, dependencies};
use crate::support::macho_tools;
use serde_json::{Value, json};
use std::ffi::OsStr;
use std::path::PathBuf;

/// A TAPI v4 document for `<arch>-macos` installed as `name`, exporting
/// `symbols` and re-exporting `edges`.
fn yaml_document(arch: &str, name: &str, symbols: &[&str], edges: &[&str]) -> String {
    let mut text = format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: {name}\n");
    if !symbols.is_empty() {
        text += &format!("exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ {} ]\n", symbols.join(", "));
    }
    if !edges.is_empty() {
        text +=
            &format!("reexported-libraries:\n  - targets: [ {arch}-macos ]\n    libraries: [ {} ]\n", edges.join(", "));
    }
    text
}

/// A TAPI v5 library record for `target` installed as `name`, exporting
/// `symbol`.
pub(crate) fn library(name: &str, target: &str, symbol: Option<&str>) -> Value {
    let mut value = json!({"target_info": [{"target": target}], "install_names": [{"name": name}]});
    if let Some(symbol) = symbol {
        value["exported_symbols"] = json!([{"data": {"global": [symbol]}}]);
    }
    value
}

pub(crate) fn document(main: Value, children: Vec<Value>) -> String {
    json!({"tapi_tbd_version": 5, "main_library": main, "libraries": children}).to_string()
}

/// `-dylib` flags for a `/consumer` linked as client `Allowed`.
pub(crate) fn client_flags(arch: &str) -> Vec<&str> {
    vec![
        "-arch",
        arch,
        "-dylib",
        "-platform_version",
        "macos",
        "13",
        "13",
        "-install_name",
        "/consumer",
        "-client_name",
        "Allowed",
        "-no_uuid",
    ]
}

/// An object whose `_root` points at `symbol`.
pub(crate) fn referrer(t: &RetainedLinks, arch: &str, symbol: &str) -> PathBuf {
    t.asm(arch, &format!(".data\n.globl _root\n_root: .quad {symbol}\n"))
}

fn foreign(arch: &str) -> &'static str {
    if arch == "arm64" { "x86_64-macos" } else { "arm64-macos" }
}

/// Inlined YAML re-exports count only once the root reaches them, through
/// any number of edges and in either document order: `_bar` binds only
/// then, and only then does a missing library a reached document re-exports
/// fail the link.
#[test]
fn yaml_reexports_need_root_reachability_and_follow_transitive_edges() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    let absent = t.path("absent.dylib");
    let absent = [absent.to_str().unwrap()];
    for arch in ARCHES {
        for external in [false, true] {
            let obj = referrer(&t, arch, if external { "_foo" } else { "_bar" });
            for reachable in [false, true] {
                for reverse in [false, true] {
                    let root = yaml_document(arch, "/root", &["_foo"], if reachable { &["/child"] } else { &[] });
                    let mut children = [
                        yaml_document(arch, "/child", &[], &["/sibling"]),
                        yaml_document(arch, "/sibling", &["_bar"], if external { &absent } else { &[] }),
                    ];
                    if reverse {
                        children.reverse();
                    }
                    let text = root + &children.concat() + "...\n";
                    let success = if external { !reachable } else { reachable };
                    t.check_stub(&text, &[&obj], &client_flags(arch), success, None);
                }
            }
        }
    }
}

/// A JSON re-export's `targets` selects it before its library is looked
/// up: an absent, non-array or non-string-bearing selector applies it, as
/// does one naming this target; an empty, bare-arch or foreign one drops it.
#[test]
fn json_reexport_target_selectors_apply_before_discovery() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    let missing = t.path("libAbsent.dylib");
    let missing = missing.to_str().unwrap();
    for arch in ARCHES {
        let obj = referrer(&t, arch, "_foo");
        let target = format!("{arch}-macos");
        let selectors: [(&str, Value, bool); 15] = [
            ("absent", Value::Null, true),
            ("null", Value::Null, true),
            ("integer", json!(17), true),
            ("boolean", json!(false), true),
            ("object", json!({}), true),
            ("scalar", json!(target), true),
            ("empty", json!([]), false),
            ("integer-array", json!([17]), true),
            ("null-array", json!([null]), true),
            ("object-array", json!([{}]), true),
            ("bare", json!([arch]), false),
            ("current", json!([target]), true),
            ("foreign", json!([foreign(arch)]), false),
            ("mixed-current", json!([target, 17]), true),
            ("mixed-foreign", json!([foreign(arch), 17]), true),
        ];
        for (label, selector, live) in selectors {
            let mut root = library("/usr/lib/libRoot.dylib", &target, Some("_foo"));
            let mut entry = json!({"names": [missing]});
            if label != "absent" {
                entry["targets"] = selector;
            }
            root["reexported_libraries"] = json!([entry]);
            let log = t.check_stub(&document(root, vec![]), &[&obj], &client_flags(arch), !live, Some("re-export"));
            if live {
                assert!(log.contains(missing), "{label}: {log}");
            }
        }
    }
}

/// A selected re-export of a malformed stub fails the link, naming it, and
/// a repaired one links again; an unselected one is never read.
#[test]
fn selected_malformed_reexport_fails_until_repaired() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    let dependency = t.path("libDependency.dylib");
    let name = dependency.to_str().unwrap();
    for arch in ARCHES {
        let obj = referrer(&t, arch, "_foo");
        let target = format!("{arch}-macos");
        let good = library(name, &target, None);
        let mut bad = good.clone();
        bad["exported_symbols"] = json!([{"data": {"global": [17]}}]);
        for (valid, active) in [(true, true), (false, true), (false, false), (true, true), (false, true), (true, true)]
        {
            std::fs::write(&dependency, document(if valid { good.clone() } else { bad.clone() }, vec![])).unwrap();
            let mut root = library("/usr/lib/libRoot.dylib", &target, Some("_foo"));
            let selector = if active { target.as_str() } else { foreign(arch) };
            root["reexported_libraries"] = json!([{"targets": [selector], "names": [name]}]);
            let log = t.check_stub(&document(root, vec![]), &[&obj], &client_flags(arch), valid || !active, None);
            if active && !valid {
                assert!(log.contains(name), "{log}");
            }
        }
    }
}

/// Text stubs' re-export promises are mandatory, but a binary dylib whose
/// re-exported library is missing still links, as before.
#[test]
fn binary_dylib_with_missing_reexport_still_links() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    for arch in ARCHES {
        let obj = referrer(&t, arch, "_foo");
        let definitions = t.asm(arch, ".text\n.globl _foo\n_foo: ret\n");
        let empty = t.asm(arch, ".text\n.globl _bar\n_bar: ret\n");
        let leaf_name = t.path("leaf.dylib");
        let binary_name = t.path("binary.dylib");
        let common = ["-arch", arch, "-dylib", "-platform_version", "macos", "13", "13", "-no_uuid"];
        let common = common.map(OsStr::new);
        let leaf_flags = [&common[..], &["-install_name".as_ref(), leaf_name.as_os_str()]].concat();
        let (leaf, _) = t.link(true, &[&empty], &leaf_flags, "leaf.dylib");
        assert!(leaf.status.success(), "{}", String::from_utf8_lossy(&leaf.stderr));
        let binary_flags = [
            &common[..],
            &["-install_name".as_ref(), binary_name.as_os_str(), "-reexport_library".as_ref(), leaf_name.as_os_str()],
        ]
        .concat();
        let (binary, _) = t.link(true, &[&definitions], &binary_flags, "binary.dylib");
        assert!(binary.status.success(), "{}", String::from_utf8_lossy(&binary.stderr));
        std::fs::remove_file(&leaf_name).unwrap();
        let (image, _) = t.compare(&[&obj, &binary_name], &client_flags(arch), true);
        let names: Vec<_> = dependencies(&image).into_iter().map(|(name, _, _)| name).collect();
        assert!(names.contains(&binary_name.to_str().unwrap().as_bytes().to_vec()), "{names:?}");
    }
}

/// A YAML stream's documents end explicitly (`...`) or implicitly at the
/// next `---`; a v1-style child document between two v4 ones keeps its own
/// identity whether or not it starts with `---` and whatever arch it names.
#[test]
fn yaml_explicit_and_implicit_document_ends_keep_identities() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    for arch in ARCHES {
        let obj = referrer(&t, arch, "_foo");
        let target = format!("{arch}-macos");
        let root = format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {target} ]\ninstall-name: /usr/lib/libRoot.dylib\n\
             current-version: 3.2.1\ncompatibility-version: 2.1\nexports:\n - targets: [ {target} ]\n   \
             symbols: [ _foo ]\n...\n"
        );
        for explicit in [false, true] {
            for excluded in [false, true] {
                let selected = if excluded { foreign(arch).trim_end_matches("-macos") } else { arch };
                let child = format!(
                    "{}archs: [ {selected} ]\nplatform: macosx\ninstall-name: /usr/lib/libChild.dylib\n\
                     current-version: 9.8.7\ncompatibility-version: 7.6.5\nexports:\n - archs: [ {selected} ]\n   \
                     symbols: [ _bar ]\n...\n",
                    if explicit { "---\n" } else { "" }
                );
                let tail = format!(
                    "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {target} ]\ninstall-name: /usr/lib/libTail.dylib\n...\n"
                );
                t.check_stub(&(root.clone() + &child + &tail), &[&obj], &client_flags(arch), true, None);
            }
        }
    }
}
