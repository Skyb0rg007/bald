//! Mach-O backend tests: ld64 options, as Apple `ld` treats them.
//!
//! Several of these were misread by the generic parser's prefix rules before
//! the ld64 options were claimed first: `-oso_prefix` as `-o so_prefix`,
//! `-exported_symbol`'s argument as an input, `-macos_version_min` as an
//! `-m` emulation.

use bald_test_support_macho::image::*;
use bald_test_support_macho::macho::*;

const MAIN: &str = "int exported_fn(void) { return 42; }
int helper(void) { return 7; }
int main(void) { return exported_fn() + helper(); }";

/// Load commands and header, as llvm-objdump prints them.
fn private_headers(path: &std::path::Path) -> String {
    let output = llvm_tool("llvm-objdump")
        .args(["--macho", "--private-headers"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "llvm-objdump: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Link `MAIN` (or a library) with `flags`; None when the tools are missing.
fn link(dylib: bool, flags: &[&str]) -> Option<(Md, std::path::PathBuf)> {
    if !have_tools() {
        eprintln!("skipping: no arm64 clang or LLVM tools");
        return None;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return None;
    };
    let t = Md::new();
    let object = if dylib {
        t.cc("lib.c", "int lib_fn(void) { return 1; }")
    } else {
        t.cc("main.c", MAIN)
    };
    let mut all = vec!["-arch", "arm64", "-syslibroot", &sdk, "-lSystem"];
    if dylib {
        all.extend(["-dylib", "-install_name", "/x/libq.dylib"]);
    }
    all.extend(flags);
    let (out, output) = t.link_to(if dylib { "libq.dylib" } else { "a.out" }, &[&object], &all);
    assert!(
        output.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some((t, out))
}

fn header_flags(path: &std::path::Path) -> String {
    let headers = private_headers(path);
    headers
        .lines()
        .skip_while(|line| !line.contains("magic"))
        .nth(1)
        .unwrap_or_default()
        .to_string()
}

/// Apple `ld` marks only a dylib extension-safe, and every dylib without a
/// re-export as having none; any two-level image has no undefined symbols
/// in the header's sense.
#[test]
fn header_flags_follow_apple_ld() {
    let Some((_t, dylib)) = link(true, &["-application_extension"]) else {
        return;
    };
    let flags = header_flags(&dylib);
    for flag in ["NOUNDEFS", "NO_REEXPORTED_DYLIBS", "APP_EXTENSION_SAFE"] {
        assert!(flags.contains(flag), "{flag} missing: {flags}");
    }
    let (_t, exe) = link(false, &["-application_extension"]).unwrap();
    let flags = header_flags(&exe);
    assert!(flags.contains("NOUNDEFS"), "{flags}");
    assert!(!flags.contains("APP_EXTENSION_SAFE"), "{flags}");
    let (_t, dylib) = link(true, &["-mark_dead_strippable_dylib"]).unwrap();
    assert!(header_flags(&dylib).contains("DEAD_STRIPPABLE_DYLIB"));
}

#[test]
fn optional_load_commands() {
    let Some((_t, exe)) = link(false, &["-no_uuid", "-no_function_starts"]) else {
        return;
    };
    let headers = private_headers(&exe);
    assert!(!headers.contains("LC_UUID"), "{headers}");
    assert!(!headers.contains("LC_FUNCTION_STARTS"), "{headers}");

    let (_t, exe) = link(false, &["-stack_size", "0x1000000"]).unwrap();
    assert!(
        private_headers(&exe).contains("stacksize 16777216"),
        "LC_MAIN stack size"
    );

    let (_t, dylib) = link(true, &["-umbrella", "Foo"]).unwrap();
    let headers = private_headers(&dylib);
    assert!(
        headers.contains("LC_SUB_FRAMEWORK") && headers.contains("umbrella Foo"),
        "{headers}"
    );
}

/// `-macos_version_min` sets the deployment target, and with no SDK
/// version given, the SDK too.
#[test]
fn macos_version_min_sets_the_deployment_target() {
    let Some((_t, exe)) = link(false, &["-macos_version_min", "13.0"]) else {
        return;
    };
    let headers = private_headers(&exe);
    assert!(
        headers.contains("minos 13.0") && headers.contains("sdk 13.0"),
        "{headers}"
    );
}

/// One name at a time, as the list files do; a hidden external stays a
/// private extern, as Apple `ld` leaves it.
#[test]
fn single_symbol_export_control() {
    let Some((_t, exe)) = link(
        false,
        &[
            "-exported_symbol",
            "_main",
            "-unexported_symbol",
            "_exported_fn",
        ],
    ) else {
        return;
    };
    let exports = exports_text(&exe);
    assert!(exports.contains("_main"), "{exports}");
    assert!(!exports.contains("_exported_fn"), "{exports}");
    let symbols = llvm_tool("llvm-nm").arg("-m").arg(&exe).output().unwrap();
    let symbols = String::from_utf8_lossy(&symbols.stdout);
    assert!(
        symbols
            .lines()
            .any(|line| line.contains("was a private external") && line.contains("_exported_fn")),
        "{symbols}"
    );
}

/// `-oso_prefix` trims debug-map object paths, and names no output.
#[test]
fn oso_prefix_trims_object_paths() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let source = t.path("main.c");
    std::fs::write(&source, MAIN).unwrap();
    let object = t.path("main.o");
    let status = std::process::Command::new("clang")
        .args(["-target", "arm64-apple-macos11", "-g", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .status()
        .unwrap();
    assert!(status.success());
    // The path as clang was given it, which is how it reaches the map.
    let prefix = format!("{}/", t.dir.path().display());
    let (exe, output) = t.link(
        &[&object],
        &["-arch", "arm64", "-static", "-oso_prefix", &prefix],
    );
    assert!(
        output.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stabs = llvm_tool("llvm-nm").arg("-pa").arg(&exe).output().unwrap();
    let stabs = String::from_utf8_lossy(&stabs.stdout);
    let oso = stabs.lines().find(|line| line.contains(" OSO ")).unwrap();
    assert!(oso.ends_with(" main.o"), "{oso}");
}

/// `-add_empty_section` creates the section with nothing in it.
#[test]
fn empty_section_is_created() {
    let Some((_t, exe)) = link(false, &["-add_empty_section", "__DATA", "__empty"]) else {
        return;
    };
    let headers = private_headers(&exe);
    let section = headers.split("sectname __empty").nth(1).expect(&headers);
    assert!(section.contains("size 0x0000000000000000"), "{section}");
}

/// `-search_dylibs_first` takes a later directory's dylib over an earlier
/// directory's archive.
#[test]
fn search_dylibs_first_prefers_any_dylib() {
    let Some((t, _)) = link(true, &[]) else {
        return;
    };
    let lib = t.cc("q.c", "int lib_fn(void) { return 1; }");
    let archive_dir = t.path("a");
    let dylib_dir = t.path("d");
    std::fs::create_dir_all(&archive_dir).unwrap();
    std::fs::create_dir_all(&dylib_dir).unwrap();
    let status = std::process::Command::new("ar")
        .arg("rcs")
        .arg(archive_dir.join("libq.a"))
        .arg(&lib)
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::copy(t.path("libq.dylib"), dylib_dir.join("libq.dylib")).unwrap();
    let main = t.cc(
        "use.c",
        "int lib_fn(void); int main(void) { return lib_fn(); }",
    );
    for (first, expected) in [(false, false), (true, true)] {
        let mut flags = vec![
            "-arch",
            "arm64",
            "-static",
            "-L",
            archive_dir.to_str().unwrap(),
            "-L",
            dylib_dir.to_str().unwrap(),
            "-lq",
        ];
        if first {
            flags.push("-search_dylibs_first");
        }
        let (exe, output) = t.link(&[&main], &flags);
        assert!(output.status.success());
        assert_eq!(
            private_headers(&exe).contains("/x/libq.dylib"),
            expected,
            "search_dylibs_first={first}"
        );
    }
}

/// Accepted as Apple `ld` accepts them.
#[test]
fn accepted_ld64_spellings() {
    let Some((_t, _)) = link(
        false,
        &[
            "-objc_abi_version",
            "2",
            "-adhoc_codesign",
            "-thread_count",
            "2",
            "-no_application_extension",
        ],
    ) else {
        return;
    };
}

/// Two dylibs, one of which the program uses.
fn used_and_unused_dylibs(t: &Md, sdk: &str) -> (std::path::PathBuf, [std::path::PathBuf; 2]) {
    let mut dylibs = Vec::new();
    for name in ["used", "unused"] {
        let object = t.cc(
            &format!("{name}.c"),
            &format!("int {name}_fn(void) {{ return 1; }}"),
        );
        let file = format!("lib{name}.dylib");
        let install = format!("/x/lib{name}.dylib");
        let (path, output) = t.link_to(
            &file,
            &[&object],
            &[
                "-arch",
                "arm64",
                "-syslibroot",
                sdk,
                "-lSystem",
                "-dylib",
                "-install_name",
                &install,
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        dylibs.push(path);
    }
    let main = t.cc(
        "main.c",
        "int used_fn(void); int main(void) { return used_fn(); }",
    );
    (main, [dylibs[0].clone(), dylibs[1].clone()])
}

/// `-dead_strip_dylibs` drops a dylib nothing is imported from, unless it
/// was named with `-needed_library`; libSystem stays, as Apple `ld` keeps it.
#[test]
fn dead_strip_dylibs_keeps_needed_ones() {
    if !have_tools() {
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let (main, [used, unused]) = used_and_unused_dylibs(&t, &sdk);
    let base = [
        "-arch",
        "arm64",
        "-syslibroot",
        &sdk,
        "-lSystem",
        "-dead_strip_dylibs",
    ];
    let (exe, output) = t.link(&[&main, &used, &unused], &base);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let headers = private_headers(&exe);
    assert!(headers.contains("/x/libused.dylib"), "{headers}");
    assert!(!headers.contains("/x/libunused.dylib"), "{headers}");
    assert!(headers.contains("libSystem"), "{headers}");

    let mut flags = base.to_vec();
    flags.extend(["-needed_library", unused.to_str().unwrap()]);
    let (exe, output) = t.link(&[&main, &used], &flags);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(private_headers(&exe).contains("/x/libunused.dylib"));
}

/// `-reexport_library` loads the dylib with LC_REEXPORT_DYLIB, and the
/// output no longer claims to have none.
#[test]
fn reexported_dylib_command() {
    if !have_tools() {
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let (_, [_, unused]) = used_and_unused_dylibs(&t, &sdk);
    let object = t.cc("umbrella.c", "int umbrella_fn(void) { return 2; }");
    let (dylib, output) = t.link_to(
        "libumbrella.dylib",
        &[&object],
        &[
            "-arch",
            "arm64",
            "-syslibroot",
            &sdk,
            "-lSystem",
            "-dylib",
            "-install_name",
            "/x/libumbrella.dylib",
            "-reexport_library",
            unused.to_str().unwrap(),
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let headers = private_headers(&dylib);
    let reexport = headers
        .split("cmd LC_REEXPORT_DYLIB")
        .nth(1)
        .expect(&headers);
    assert!(reexport.contains("/x/libunused.dylib"), "{headers}");
    assert!(!header_flags(&dylib).contains("NO_REEXPORTED_DYLIBS"));
}

/// `-U` lets one name stay undefined, bound by flat lookup at runtime.
#[test]
fn single_dynamic_lookup_name() {
    if !have_tools() {
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let main = t.cc(
        "main.c",
        "int missing(void); int main(void) { return missing(); }",
    );
    let base = ["-arch", "arm64", "-syslibroot", &sdk, "-lSystem"];
    let (_, output) = t.link(&[&main], &base);
    assert!(
        !output.status.success(),
        "an undefined name must fail without -U"
    );
    let mut flags = base.to_vec();
    flags.extend(["-U", "_missing"]);
    let (exe, output) = t.link(&[&main], &flags);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let fixups = fixups_text(&exe);
    assert!(fixups.contains("_missing"), "{fixups}");
}

/// A bundle linked with `-bundle_loader` binds to its loading executable's
/// exports, which dyld resolves when the executable loads it.
#[test]
fn bundle_binds_to_its_loader() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let host = t.cc(
        "host.c",
        r#"#include <dlfcn.h>
int host_value(void) { return 40; }
int main(int argc, char **argv) {
    void *handle = dlopen(argv[1], RTLD_NOW);
    if (!handle) return 99;
    int (*plugin)(void) = (int (*)(void))dlsym(handle, "plugin_value");
    return plugin();
}"#,
    );
    let plugin = t.cc(
        "plugin.c",
        "int host_value(void); int plugin_value(void) { return host_value() + 2; }",
    );
    let base = ["-arch", "arm64", "-syslibroot", &sdk, "-lSystem"];
    let mut host_flags = base.to_vec();
    host_flags.push("-export_dynamic");
    let (exe, output) = t.link(&[&host], &host_flags);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut bundle_flags = base.to_vec();
    bundle_flags.extend(["-bundle", "-bundle_loader", exe.to_str().unwrap()]);
    let (bundle, output) = t.link_to("plugin.bundle", &[&plugin], &bundle_flags);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let status = std::process::Command::new(&exe)
        .arg(&bundle)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(42));
}

/// `-no_adhoc_codesign` leaves the image unsigned, ending with its string
/// table as Apple `ld` ends it, and still gives it a UUID.
#[test]
fn unsigned_output() {
    let Some((_t, exe)) = link(false, &["-no_adhoc_codesign"]) else {
        return;
    };
    let headers = private_headers(&exe);
    assert!(!headers.contains("LC_CODE_SIGNATURE"), "{headers}");
    assert!(headers.contains("LC_UUID"), "{headers}");
    let field = |name: &str| -> u64 {
        let line = headers
            .lines()
            .find(|line| line.trim_start().starts_with(name))
            .unwrap();
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    };
    let size = std::fs::metadata(&exe).unwrap().len();
    assert_eq!(size, field("stroff") + field("strsize"));
}

/// `-why_live` prints, for a symbol dead stripping kept, the references
/// from a root that kept it; for a dead one, nothing.
#[test]
fn why_live_reports_the_reference_chain() {
    if !have_tools() {
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let object = t.cc(
        "main.c",
        "int leaf(void) { return 1; }
int middle(void) { return leaf() + 1; }
int dead(void) { return leaf(); }
int main(void) { return middle(); }",
    );
    let flags = [
        "-arch",
        "arm64",
        "-syslibroot",
        &sdk,
        "-lSystem",
        "-dead_strip",
        "-why_live",
        "_leaf",
        "-why_live",
        "_dead",
    ];
    let (_, output) = t.link(&[&object], &flags);
    assert!(output.status.success());
    let report = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<&str> = report.lines().collect();
    assert_eq!(lines.len(), 3, "{report}");
    assert!(lines[0].starts_with("_leaf from ") && lines[0].ends_with("main.o"));
    assert!(lines[1].starts_with("  _middle from "));
    assert!(lines[2].starts_with("    _main from "));
}

/// `-no_compact_unwind` leaves out __unwind_info.
#[test]
fn no_unwind_info() {
    let Some((_t, exe)) = link(false, &["-no_compact_unwind"]) else {
        return;
    };
    assert!(!private_headers(&exe).contains("__unwind_info"));
    let (_t, exe) = link(false, &[]).unwrap();
    assert!(private_headers(&exe).contains("__unwind_info"));
}

/// `-pagezero_size` sizes __PAGEZERO, placing __TEXT after it, rounded up
/// to a page with a warning as Apple `ld` rounds it; zero leaves it out.
#[test]
fn pagezero_size_moves_the_text_segment() {
    let Some((_t, exe)) = link(false, &["-pagezero_size", "0x10000000"]) else {
        return;
    };
    let headers = private_headers(&exe);
    let text = headers.split("segname __TEXT\n").nth(1).expect(&headers);
    assert!(text.contains("vmaddr 0x0000000010000000"), "{headers}");

    let (_t, exe) = link(false, &["-pagezero_size", "0"]).unwrap();
    assert!(!private_headers(&exe).contains("__PAGEZERO"));

    let t = Md::new();
    let object = t.cc("main.c", MAIN);
    let sdk = sdk_path().unwrap();
    let flags = [
        "-arch",
        "arm64",
        "-syslibroot",
        &sdk,
        "-lSystem",
        "-pagezero_size",
        "0x1000",
    ];
    let (exe, output) = t.link(&[&object], &flags);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("rounded up to: 0x4000"));
    let headers = private_headers(&exe);
    let text = headers.split("segname __TEXT\n").nth(1).expect(&headers);
    assert!(text.contains("vmaddr 0x0000000000004000"), "{headers}");
}

/// Objects `lib.c` and `main.c` (calling `lib_fn`), and `lib.c` archived.
fn archive_and_main(t: &Md) -> (std::path::PathBuf, std::path::PathBuf) {
    let lib = t.cc(
        "lib.c",
        "int lib_fn(void) { return 3; } int entry2(void) { return 5; }",
    );
    let archive = t.path("libq.a");
    let status = std::process::Command::new("ar")
        .arg("rcs")
        .arg(&archive)
        .arg(&lib)
        .status()
        .unwrap();
    assert!(status.success());
    let main = t.cc(
        "main.c",
        "int lib_fn(void); int main(void) { return lib_fn(); }",
    );
    (archive, main)
}

/// `-e` names the entry exactly, as ld64 reads it, and never falls back
/// to `_main`; `-u` pulls its name from an archive, keeps it through dead
/// stripping, and fails when nothing defines it.
#[test]
fn entry_and_forced_undefined_names() {
    if !can_execute_macho() {
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let (archive, main) = archive_and_main(&t);
    let base = ["-arch", "arm64", "-syslibroot", &sdk, "-lSystem"];
    let run = |extra: &[&str], inputs: &[&std::path::Path]| {
        let mut flags = base.to_vec();
        flags.extend(extra);
        let (exe, output) = t.link(inputs, &flags);
        output
            .status
            .success()
            .then(|| std::process::Command::new(&exe).status().unwrap().code())
            .flatten()
    };
    assert_eq!(
        run(
            &["-e", "_entry2", "-force_load", archive.to_str().unwrap()],
            &[&main]
        ),
        Some(5)
    );
    assert_eq!(run(&["-e", "_nothere"], &[&main, &archive]), None);

    let other = t.cc("other.c", "int main(void) { return 0; }");
    let (exe, output) = t.link(
        &[&other, &archive],
        &[&base[..], &["-u", "_lib_fn", "-dead_strip"]].concat(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(nm(&exe).contains("_lib_fn"));
    let (_, output) = t.link(&[&other], &[&base[..], &["-u", "_nothere"]].concat());
    assert!(!output.status.success());
}

/// `-order_file` places functions in its order even without dead stripping.
#[test]
fn order_file_without_dead_strip() {
    if !have_tools() {
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let object = t.cc(
        "main.c",
        "int leaf(void) { return 1; } int middle(void) { return leaf() + 1; }
int main(void) { return middle(); }",
    );
    let order = t.path("order.txt");
    std::fs::write(&order, "_main\n_leaf\n_middle\n").unwrap();
    let flags = [
        "-arch",
        "arm64",
        "-syslibroot",
        &sdk,
        "-lSystem",
        "-order_file",
        order.to_str().unwrap(),
    ];
    let (exe, output) = t.link(&[&object], &flags);
    assert!(output.status.success());
    let addresses: Vec<u64> = ["_main", "_leaf", "_middle"]
        .iter()
        .map(|name| sym_addr(&exe, name))
        .collect();
    assert!(
        addresses.windows(2).all(|pair| pair[0] < pair[1]),
        "{addresses:x?}"
    );
}

/// `-hidden-l` links an archive whose globals the image keeps private.
#[test]
fn hidden_archive_symbols() {
    if !have_tools() {
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let (_, main) = archive_and_main(&t);
    let dir = t.path("");
    let flags = [
        "-arch",
        "arm64",
        "-syslibroot",
        &sdk,
        "-lSystem",
        "-export_dynamic",
        "-L",
        dir.to_str().unwrap(),
        "-hidden-lq",
    ];
    let (exe, output) = t.link(&[&main], &flags);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!exports_text(&exe).contains("_lib_fn"));
}

/// LC_SOURCE_VERSION carries `-source_version`, 0 without it, as Apple
/// `ld` writes it; LC_DATA_IN_CODE is always present.
#[test]
fn source_version_and_data_in_code_commands() {
    let Some((_t, exe)) = link(false, &["-source_version", "1.2.3.4.5"]) else {
        return;
    };
    let headers = private_headers(&exe);
    assert!(headers.contains("cmd LC_SOURCE_VERSION"), "{headers}");
    assert!(headers.contains("version 1.2.3.4.5"), "{headers}");
    assert!(headers.contains("cmd LC_DATA_IN_CODE"), "{headers}");
    let (_t, exe) = link(false, &[]).unwrap();
    assert!(private_headers(&exe).contains("version 0.0"));
}

/// An input's data-in-code ranges reach the output at their new offsets,
/// less those in atoms dead stripping dropped, as ld64 carries them.
#[test]
fn data_in_code_entries_follow_their_code() {
    if !have_tools() {
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let object = t.cc_for(
        "x86_64-apple-macos11",
        "dic.S",
        "    .text
    .globl _main
_main:
    xorl %eax, %eax
    ret
    .data_region jt32
    .long 1
    .long 2
    .end_data_region
    .globl _dead
_dead:
    ret
    .data_region jt8
    .byte 7
    .end_data_region
    .subsections_via_symbols
",
    );
    let base = ["-arch", "x86_64", "-syslibroot", &sdk, "-lSystem"];
    for (extra, entries) in [(&[][..], 2), (&["-dead_strip"][..], 1)] {
        let (exe, output) = t.link(&[&object], &[&base[..], extra].concat());
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let headers = private_headers(&exe);
        let command = headers.split("cmd LC_DATA_IN_CODE").nth(1).expect(&headers);
        assert!(
            command.contains(&format!("datasize {}", entries * 8)),
            "{extra:?}: {command}"
        );
        // The first range starts 3 bytes into _main (after xor and ret).
        let dataoff: u64 = (command.lines())
            .find_map(|line| line.trim().strip_prefix("dataoff "))
            .unwrap()
            .parse()
            .unwrap();
        let data = std::fs::read(&exe).unwrap();
        let first = u64::from(le32(&data, dataoff as usize));
        let main = sym_addr(&exe, "_main");
        let text = headers.split("sectname __text").nth(1).unwrap();
        // Addresses print in hex, file offsets in decimal.
        let field = |name: &str| {
            let value = (text.lines())
                .find_map(|line| line.trim().strip_prefix(name))
                .unwrap()
                .trim();
            match value.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).unwrap(),
                None => value.parse().unwrap(),
            }
        };
        assert_eq!(first, main - field("addr ") + field("offset ") + 3);
    }
}

/// An executable that links no dylib is static only when asked, as Apple
/// `ld` requires.
#[test]
fn executable_without_dylibs_needs_static() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc("main.c", "int main(void) { return 0; }");
    let (_, output) = t.link(&[&object], &["-arch", "arm64"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("-static"));
    let (_, output) = t.link(&[&object], &["-arch", "arm64", "-static"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Chained fixups from macOS 12 on arm64 and 13 on x86_64, as Apple `ld`
/// chooses them; an older dyld cannot load them. `-fixup_chains` and
/// `-no_fixup_chains` override.
#[test]
fn fixup_format_follows_the_deployment_target() {
    if !have_tools() {
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let arm = t.cc("main.c", MAIN);
    let x86 = t.cc_for("x86_64-apple-macos11", "main86.c", MAIN);
    for (object, arch, version, extra, chained) in [
        (&arm, "arm64", "11.0", None, false),
        (&arm, "arm64", "12.0", None, true),
        (&x86, "x86_64", "12.0", None, false),
        (&x86, "x86_64", "13.0", None, true),
        (&arm, "arm64", "11.0", Some("-fixup_chains"), true),
        (&arm, "arm64", "14.0", Some("-no_fixup_chains"), false),
    ] {
        let mut flags = vec![
            "-arch",
            arch,
            "-platform_version",
            "macos",
            version,
            "14.0",
            "-syslibroot",
            &sdk,
            "-lSystem",
        ];
        flags.extend(extra);
        let (exe, output) = t.link(&[object], &flags);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let headers = private_headers(&exe);
        assert_eq!(
            headers.contains("LC_DYLD_CHAINED_FIXUPS"),
            chained,
            "{arch} {version} {extra:?}"
        );
        assert_eq!(headers.contains("LC_DYLD_INFO_ONLY"), !chained);
    }
}

/// A dylib everything used from which is a weak import loads weakly, and
/// an auto-linked dylib nothing is used from is not loaded, as in Apple
/// `ld`.
#[test]
fn optional_and_unused_dylibs() {
    if !have_tools() {
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    for name in ["opt", "unused"] {
        let object = t.cc(
            &format!("{name}.c"),
            &format!("int {name}_fn(void) {{ return 1; }}"),
        );
        let file = format!("lib{name}.dylib");
        let install = format!("/x/lib{name}.dylib");
        let (_, output) = t.link_to(
            &file,
            &[&object],
            &[
                "-arch",
                "arm64",
                "-syslibroot",
                &sdk,
                "-lSystem",
                "-dylib",
                "-install_name",
                &install,
            ],
        );
        assert!(output.status.success());
    }
    let main = t.cc(
        "main.c",
        "extern int opt_fn(void) __attribute__((weak_import));
int main(void) { return opt_fn ? opt_fn() : 0; }",
    );
    // An object naming libunused for auto-linking, and nothing from it.
    let autolink = t.cc_for(
        "arm64-apple-macos11",
        "autolink.S",
        "    .linker_option \"-lunused\"\n    .text\n    .globl _unrelated\n_unrelated:\n    ret\n",
    );
    let dir = t.path("");
    let (exe, output) = t.link(
        &[&main, &autolink],
        &[
            "-arch",
            "arm64",
            "-syslibroot",
            &sdk,
            "-lSystem",
            "-L",
            dir.to_str().unwrap(),
            "-lopt",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let headers = private_headers(&exe);
    let weak = headers
        .split("cmd LC_LOAD_WEAK_DYLIB")
        .nth(1)
        .expect(&headers);
    assert!(weak.contains("/x/libopt.dylib"), "{headers}");
    assert!(!headers.contains("/x/libunused.dylib"), "{headers}");
}

/// `-all_load` loads every archive in full wherever it appears, as ld64
/// reads it, so an Objective-C category nothing names still arrives, dead
/// stripping or not.
#[test]
fn all_load_is_not_positional() {
    if !can_execute_macho() {
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let category = t.cc(
        "cat.c",
        "__attribute__((constructor)) static void loaded(void) {}
int category_marker = 7;",
    );
    let archive = t.path("libcat.a");
    let status = std::process::Command::new("ar")
        .arg("rcs")
        .arg(&archive)
        .arg(&category)
        .status()
        .unwrap();
    assert!(status.success());
    let main = t.cc("main.c", "int main(void) { return 0; }");
    for extra in [&["-all_load"][..], &["-all_load", "-dead_strip"][..]] {
        // The flag after the archive, where a positional reading ignored it.
        let flags = [
            &["-arch", "arm64", "-syslibroot", &sdk, "-lSystem"][..],
            extra,
        ]
        .concat();
        let (exe, output) = t.link(&[&main, &archive], &flags);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(nm(&exe).contains("_category_marker") || extra.contains(&"-dead_strip"));
        assert!(nm(&exe).contains("loaded"), "{extra:?}: {}", nm(&exe));
    }
}
