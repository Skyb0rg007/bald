#![cfg(target_os = "linux")]
//! `-syslibroot` search, obsolete and ignored ld64 options with their
//! operands, and client-restricted libraries, compared with ld64.lld; each
//! bald link also matches its fresh incremental twin.

use crate::weak_definition_imports_and_archive_search::{arm64, compare, dylib_flags, reference, stub};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use bald_test_support_macho::image::dylib_commands;
use bald_test_support_macho::lld_pairs::Image;
use serde_json::{Value, json};

const LC_SOURCE_VERSION: u32 = 0x2a;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const FLAGS: [&str; 10] = dylib_flags("11");

/// Both linkers link `args`, requiring `success`.
fn both(t: &AsmLinks, args: &[&str], success: bool) -> String {
    reference(t, args, success);
    compare(t, args, success)
}

/// bald as ld64.lld, without the cache or a fresh twin, on `args`.
fn fails_plainly(t: &AsmLinks, args: &[&str]) -> String {
    let output = t.run(&t.bald("ld64.lld"), args);
    assert!(!output.status.success(), "{args:?} linked");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Each `-syslibroot` root is searched in order, `-L`/`-F` folders under
/// every root, and a final `/` root drops them all while `-L` still
/// supplies the stubs.
#[test]
fn multiple_syslibroots_and_a_final_slash() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let main = arm64(&t, "main", ".data\n.globl _root\n_root: .quad _foo\n");
    stub(&t, "r1/usr/lib/libSystem.tbd", "/usr/lib/libSystem.B.dylib", &[], &[], "");
    stub(&t, "r2/usr/lib/libfoo.tbd", "/first", &["_foo"], &[], "");
    let [r1, r2] = ["r1", "r2"].map(|root| t.path(root).display().to_string());
    let roots = ["-syslibroot", r1.as_str(), "-syslibroot", r2.as_str()];
    let flags = [&FLAGS[..], &roots, &["-lSystem", "-lfoo", main.as_str()]].concat();
    both(&t, &flags, true);
    for (option, folder) in [("-L", "/usr/lib"), ("-F", "/Library/Frameworks")] {
        let selected: &[&str] = if option == "-F" {
            stub(&t, "r1/Library/Frameworks/Q.framework/Q.tbd", "/Q", &["_foo"], &[], "");
            &["-framework", "Q"]
        } else {
            &["-lfoo"]
        };
        let folder = format!("{option}{folder}");
        both(&t, &[&FLAGS[..], &["-Z"], &roots, &[folder.as_str()], selected, &[main.as_str()]].concat(), true);
    }
    stub(&t, "r1/usr/lib/libfoo.tbd", "/earlier", &["_foo"], &[], "");
    compare(&t, &flags, true);
    let names: Vec<String> =
        dylib_commands(&std::fs::read(t.path("out")).unwrap()).into_iter().map(|c| c.name).collect();
    assert!(names.iter().any(|name| name == "/earlier"), "{names:?}");
    let [l1, l2] = ["r1", "r2"].map(|root| format!("-L{}", t.path(root).join("usr/lib").display()));
    let local = [&flags[..], &["-syslibroot", "/", "-Z", l2.as_str()]].concat();
    both(&t, &local, false);
    both(&t, &[&local[..], &[l1.as_str()]].concat(), true);
}

/// Obsolete ld64 options are accepted with a warning and consume their
/// operand, whose absence is an error.
#[test]
fn obsolete_options_warn_and_consume_operands() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let main = arm64(&t, "main", ".text\n.globl _root\n_root: ret\n");
    let zero = "single_module multi_module prebind noprebind prebind_allow_overlap prebind_all_twolevel_modules \
                noprebind_all_twolevel_modules nofixprebinding seglinkedit noseglinkedit sectorder_detail \
                run_init_lazily nomultidefs twolevel_namespace_hints whatsloaded no_compact_linkedit \
                allow_heap_execute no_zero_fill_sections warn_stabs warn_commons no_order_inits no_order_data \
                dylinker bitcode_hide_symbols bitcode_verify";
    let one =
        "bitcode_symbol_map bitcode_process_mode segs_read_only_addr segs_read_write_addr seg_addr_table_filename";
    let options =
        zero.split_whitespace().map(|option| (option, false)).chain(one.split_whitespace().map(|o| (o, true)));
    for (option, operand) in options {
        let option = format!("-{option}");
        let operands: &[&str] = if operand { &["ignored"] } else { &[] };
        let log = both(&t, &[&FLAGS[..], &[option.as_str()], operands, &[main.as_str()]].concat(), true);
        assert!(log.contains("obsolete"), "{option}:\n{log}");
        if operand {
            fails_plainly(&t, &[&FLAGS[..], &[main.as_str(), "-o", "missing", option.as_str()]].concat());
        }
    }
}

/// ld64.lld 23's ignored options, with the arity each takes. bald
/// implements the upward loads, which the pinned reference ignores, so a
/// missing provider reaches input lookup; it implements the source-version
/// and version-load-command switches too, and warns for the rest. Every
/// missing operand is an error. `-preload` still forces classic fixups.
#[test]
fn pinned_warning_options_keep_their_arity() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let main = arm64(&t, "main", ".text\n.globl _root\n_root: ret\n");
    let records: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/macho-ignored-options.json"
    )))
    .unwrap();
    for record in records.as_array().unwrap() {
        let option = record["option"].as_str().unwrap();
        let count = record["arity"].as_u64().unwrap() as usize;
        let joined = format!("{option}ignored");
        let args: Vec<&str> = if record["joined"].as_bool().unwrap() {
            vec![joined.as_str()]
        } else {
            [&[option][..], &vec!["ignored"; count]].concat()
        };
        let flags = [&FLAGS[..], &args, &[main.as_str()]].concat();
        reference(&t, &flags, true);
        if option.starts_with("-upward") {
            let stderr = fails_plainly(&t, &[&flags[..], &["-o", "plain"]].concat());
            assert!(stderr.contains("ignored"), "{option}:\n{stderr}");
            assert!(stderr.contains("not found") || stderr.contains("No such file"), "{option}:\n{stderr}");
            continue;
        }
        let log = compare(&t, &flags, true);
        if ["-add_source_version", "-no_source_version"].contains(&option) {
            let has = Image::read(&t.path("out")).has_command(LC_SOURCE_VERSION);
            assert_eq!(has, option == "-add_source_version", "{option}");
        } else if option == "-version_load_command" {
            let fixed =
                ["-arch", "arm64", "-static", "-e", "_root", "-platform_version", "macos", "11", "11", "-no_uuid"];
            for extra in [&[][..], &[option]] {
                compare(&t, &[&fixed[..], extra, &[main.as_str()]].concat(), true);
                assert_eq!(Image::read(&t.path("out")).has_command(LC_BUILD_VERSION), !extra.is_empty(), "{option}");
            }
        } else {
            assert!(log.contains("ignored by bald"), "{option}:\n{log}");
        }
        for present in 0..count {
            let operands = vec!["ignored"; present];
            fails_plainly(&t, &[&FLAGS[..], &[main.as_str(), "-o", "missing", option], &operands[..]].concat());
        }
    }
    let preload = [&dylib_flags("13")[..], &["-preload", main.as_str()]].concat();
    reference(&t, &preload, true);
    compare(&t, &preload, true);
    for image in ["reference", "out"] {
        let image = Image::read(&t.path(image));
        assert!(image.has_command(LC_DYLD_INFO_ONLY) && !image.has_command(LC_DYLD_CHAINED_FIXUPS));
    }
    let invalid: [&[&str]; 3] =
        [&["-preload", "-fixup_chains"], &["-seg_addr_table", "ignored"], &["-allow_stack_execute=1"]];
    for options in invalid {
        both(&t, &[&FLAGS[..], options, &[main.as_str()]].concat(), false);
    }
}

/// Pinned LLD 23 derives the client name from the output's basename, not
/// from `-install_name` or `-umbrella`: a library allowing client Foo under
/// umbrella System refuses those links and admits `-client_name Foo`, as
/// a TAPI v3, v4 (with a YAML anchor too) or JSON stub and as a dylib.
#[test]
fn client_restrictions_keep_the_pinned_output_client_policy() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let main = arm64(&t, "main", ".data\n.globl _root\n_root: .quad _foo\n");
    let restricted = "parent-umbrella:\n  - targets: [ arm64-macos ]\n    umbrella: System\nallowable-clients:\n  \
                      - targets: [ arm64-macos ]\n    clients: [ Foo ]\n";
    for representation in ["yaml3", "yaml4", "properties", "json", "binary"] {
        let text = match representation {
            "yaml3" => "--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx\ninstall-name: /restricted\n\
                        parent-umbrella: System\nexports:\n  - archs: [ arm64 ]\n    allowable-clients: [ Foo ]\n    \
                        symbols: [ _foo ]\n...\n"
                .to_owned(),
            "json" => json!({"tapi_tbd_version": 5, "main_library": {
                "target_info": [{"target": "arm64-macos"}], "install_names": [{"name": "/restricted"}],
                "parent_umbrellas": [{"targets": ["arm64-macos"], "umbrella": "System"}],
                "allowable_clients": [{"clients": ["Foo"]}], "exported_symbols": [{"data": {"global": ["_foo"]}}]}})
            .to_string(),
            _ => {
                let path = stub(&t, "restricted.tbd", "/restricted", &["_foo"], &[], restricted);
                let text = std::fs::read_to_string(path).unwrap();
                if representation == "properties" {
                    text.replace("install-name: /restricted", "install-name: &name /restricted")
                } else {
                    text
                }
            }
        };
        t.write("restricted.tbd", &text);
        let mut provider = "restricted.tbd";
        if representation == "binary" {
            let definition = arm64(&t, "provider", ".text\n.globl _foo\n_foo: ret\n");
            let [lld, _] = t.lld_pair(Flavor::Ld64Lld);
            let args = [&FLAGS[..], &["-umbrella", "System", "-allowable_client", "Foo", definition.as_str()]].concat();
            t.link_to_ok(&lld, "provider.dylib", &args, false);
            provider = "provider.dylib";
        }
        let refused: [&[&str]; 3] = [
            &["-install_name", "/x/libFoo.dylib"],
            &["-install_name", "/System.framework/System"],
            &["-umbrella", "System"],
        ];
        for extra in refused {
            both(&t, &[&FLAGS[..], extra, &[main.as_str(), provider]].concat(), false);
        }
        both(&t, &[&FLAGS[..], &["-client_name", "Foo", main.as_str(), provider]].concat(), true);
    }
}
