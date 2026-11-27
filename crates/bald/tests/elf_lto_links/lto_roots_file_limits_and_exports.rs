#![cfg(target_os = "linux")]
//! GCC and clang (full and thin) LTO links through bald and through GNU ld
//! 2.44 or LLD: native and hook roots of IR, an IR entry point, low open-file
//! limits, and exports under `--exclude-libs` and version scripts.

use super::support::have_gcc_lto;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::process::{Command, Output};

const MODES: [(&str, &str); 3] = [("gcc", "-flto"), ("clang", "-flto=full"), ("clang", "-flto=thin")];

fn links() -> Option<AsmLinks> {
    let t = AsmLinks::ready(&["gcc", "clang", "ar", "readelf", "nm"], true)?;
    if !have_gcc_lto(&t.path("")) {
        return None;
    }
    std::fs::create_dir(t.path("ref")).unwrap();
    std::os::unix::fs::symlink(gnu_ld(), t.path("ref/ld.bfd")).unwrap();
    Some(t)
}

fn link(t: &AsmLinks, (cc, flag): (&str, &str), own: bool, args: &[&str], limit: Option<u32>) -> Output {
    let select = match (cc, own) {
        ("gcc", true) => vec![format!("-B{}/", t.bald("ld.bfd").parent().unwrap().display()), "-fuse-ld=bfd".into()],
        ("gcc", false) => vec![format!("-B{}/", t.path("ref").display()), "-fuse-ld=bfd".into()],
        (_, true) => vec![format!("--ld-path={}", t.bald("ld.lld").display())],
        (_, false) => vec![format!("--ld-path={}", reference_lld_path(Flavor::LdLld).display())],
    };
    let mut command = Command::new("bash");
    let limit = limit.map_or_else(String::new, |limit| format!("ulimit -n {limit} && "));
    command.arg("-c").arg(format!("{limit}exec \"$0\" \"$@\"")).arg(cc).arg(flag).args(&select);
    if own {
        command.arg("-Wl,--no-fork");
    }
    command.args(args).current_dir(t.path("")).env("BALD_CACHE", "0").output().unwrap()
}

fn link_ok(t: &AsmLinks, mode: (&str, &str), own: bool, args: &[&str]) {
    let output = link(t, mode, own, args, None);
    assert!(output.status.success(), "{mode:?} own={own} {args:?}:\n{}", String::from_utf8_lossy(&output.stderr));
}

fn has_symbol(listing: &str, name: &str) -> bool {
    listing.lines().any(|line| line.split_whitespace().last() == Some(name))
}

#[test]
fn native_roots_and_lifecycle_hooks_of_ir_match_the_reference() {
    let Some(t) = links() else { return };
    for mode in MODES {
        let (cc, flag) = mode;
        let ir = t.compile(
            cc,
            "ir.c",
            &[flag, "-O2", "-ffunction-sections"],
            "int foo(void){return 42;} void user_begin(void){} void user_end(void){} int dead(void){return 99;}",
        );
        t.tool("ar", &["rcs", "libir.a", &ir]);
        for (weak, archive, reverse) in (0..8).map(|bits| (bits & 4 != 0, bits & 2 != 0, bits & 1 != 0)) {
            let declaration = if weak { "int foo(void) __attribute__((weak));" } else { "int foo(void);" };
            let main =
                t.compile(cc, "main.c", &["-O2"], &format!("{declaration}int main(void){{return foo ? foo() : 7;}}"));
            for roots in [&[][..], &["-Wl,-u,foo"], &["-Wl,-init,user_begin,-fini,user_end"]] {
                let mut objects = [main.as_str(), if archive { "libir.a" } else { &ir }];
                if reverse {
                    objects.reverse();
                }
                // GNU archive-before-reference ordering is intentional; a group
                // gives both personalities one extraction contract.
                let args = [
                    &["-Wl,--start-group"],
                    &objects[..],
                    &["-Wl,--end-group", "-Wl,--gc-sections"],
                    roots,
                    &["-o", "out"],
                ]
                .concat();
                let results: Vec<_> = [false, true]
                    .into_iter()
                    .map(|own| {
                        link_ok(&t, mode, own, &args);
                        let symbols = t.tool("nm", &["out"]);
                        let dynamic = t.tool("readelf", &["-dW", "out"]);
                        let names = ["user_begin", "user_end", "dead"].map(|name| has_symbol(&symbols, name));
                        (t.exit_code("out"), names, dynamic.contains("(INIT)"), dynamic.contains("(FINI)"))
                    })
                    .collect();
                let what = (mode, weak, archive, reverse, roots);
                if cc == "gcc" && roots == ["-Wl,-init,user_begin,-fini,user_end"] {
                    // GCC with GNU ld may internalize these hook names before
                    // GNU ld sees the generated objects; bald preserves them.
                    assert_eq!(results[1].0, Some(if weak && archive { 7 } else { 42 }), "{what:?}");
                } else {
                    assert_eq!(results[0], results[1], "{what:?}");
                }
            }
        }
    }
}

#[test]
fn an_ir_entry_point_is_a_gc_root() {
    let Some(t) = links() else { return };
    for mode in MODES {
        let (cc, flag) = mode;
        let ir = t.compile(
            cc,
            "start.c",
            &[flag, "-O2", "-ffunction-sections"],
            "void ir_entry(void){__asm__ volatile(\"mov $42, %edi; mov $60, %eax; syscall\"); __builtin_unreachable();} \
             int dead(void){return 99;}",
        );
        t.tool("ar", &["rcs", "libstart.a", &ir]);
        for input in [ir.as_str(), "libstart.a"] {
            let args = ["-nostdlib", "-static", "-no-pie", "-Wl,-e,ir_entry,--gc-sections", input, "-o", "out"];
            let results: Vec<_> = [false, true]
                .into_iter()
                .map(|own| {
                    link_ok(&t, mode, own, &args);
                    t.exit_code("out")
                })
                .collect();
            assert_eq!(results, [Some(42); 2], "{mode:?} {input}");
        }
    }
}

#[test]
fn low_open_file_limits_fail_cleanly_and_leave_later_links_intact() {
    let Some(t) = links() else { return };
    for mode in MODES {
        let (cc, flag) = mode;
        let members: Vec<String> = (0..40)
            .map(|i| t.compile(cc, &format!("f{i}.c"), &[flag, "-O1"], &format!("int f{i}(void){{return {i};}}")))
            .collect();
        let declarations: String = (0..40).map(|i| format!("int f{i}(void);")).collect();
        let sum = (0..40).map(|i| format!("f{i}()")).collect::<Vec<_>>().join("+");
        let main = t.compile(cc, "main.c", &["-O1"], &format!("{declarations}int main(void){{return {sum}-780;}}"));
        let members: Vec<&str> = members.iter().map(String::as_str).collect();
        for (library, flags) in [("full.a", "rcs"), ("thin.a", "rcsT")] {
            t.tool("ar", &[&[flags, library][..], &members].concat());
            for hard in [32, 64, 256] {
                let output = link(&t, mode, true, &[&main, library, "-o", "out"], Some(hard));
                let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
                if output.status.success() {
                    assert_eq!(t.exit_code("out"), Some(0), "{mode:?} {library} {hard}");
                } else {
                    assert!(!stderr.contains("panicked"), "{stderr}");
                    let diagnosed =
                        ["too many open files", "cannot", "failed", "error"].iter().any(|word| stderr.contains(word));
                    assert!(diagnosed, "{mode:?} {library} {hard}: {stderr}");
                }
            }
            // A failed link must not contaminate subsequent links.
            link(&t, mode, true, &[&main, library, "-Wl,-u,missing,--no-undefined", "-o", "out"], None);
            let output = link(&t, mode, true, &[&main, library, "-o", "out"], Some(256));
            assert!(output.status.success(), "{mode:?} {library}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(t.exit_code("out"), Some(0), "{mode:?} {library}");
        }
    }
}

fn exported(t: &AsmLinks, keep: impl Fn(&str) -> bool) -> Vec<String> {
    let symbols = t.tool("readelf", &["--dyn-syms", "-W", "out"]);
    let mut names: Vec<String> = symbols
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .filter(|name| keep(name))
        .map(str::to_owned)
        .collect();
    names.sort();
    names
}

#[test]
fn ir_exports_follow_exclude_libs_and_version_scripts() {
    let Some(t) = links() else { return };
    t.write("versions", "V1 { global: api; local: *; };");
    for mode in MODES {
        let (cc, flag) = mode;
        let ir = t.compile(
            cc,
            "api.c",
            &[flag, "-O2", "-fPIC"],
            "int hidden(void){return 2;} int api(void){return 42;} int helper(void){return hidden();}",
        );
        t.tool("ar", &["rcs", "libapi.a", &ir]);
        for (exclude, version) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut args = vec!["-shared", "-Wl,--whole-archive", "libapi.a", "-Wl,--no-whole-archive", "-o", "out"];
            if exclude {
                args.push("-Wl,--exclude-libs,ALL");
            }
            if version {
                args.push("-Wl,--version-script=versions");
            }
            let results: Vec<_> = [false, true]
                .into_iter()
                .map(|own| {
                    link_ok(&t, mode, own, &args);
                    let names = ["api", "helper", "hidden"];
                    exported(&t, |name| names.iter().any(|api| name == *api || name == format!("{api}@@V1")))
                })
                .collect();
            assert_eq!(results[0], results[1], "{mode:?} exclude={exclude} version={version}");
        }
    }
}

#[test]
fn version_script_patterns_select_cxx_ir_exports_like_lld() {
    let Some(t) = links() else { return };
    for flag in ["-flto=full", "-flto=thin"] {
        let ir =
            t.compile("clang", "api.cpp", &[flag, "-fPIC", "-O2"], "int api(){return 42;} int hidden(){return 2;}");
        t.tool("ar", &["rcs", "libcpp.a", &ir]);
        for pattern in ["_Z3apiv", "_Z3api*", "*", "extern \"C++\" { \"api()\"; }", "extern \"C++\" { api*; }"] {
            t.write("versions", &format!("V1 {{ global: {pattern}; local: *; }};"));
            let args = [
                "-shared",
                "-Wl,--whole-archive",
                "libcpp.a",
                "-Wl,--no-whole-archive,--exclude-libs,ALL,--version-script=versions",
                "-o",
                "out",
            ];
            let results: Vec<_> = [false, true]
                .into_iter()
                .map(|own| {
                    link_ok(&t, ("clang", flag), own, &args);
                    exported(&t, |name| name.contains("_Z"))
                })
                .collect();
            assert_eq!(results[0], results[1], "{flag} {pattern}");
        }
    }
}
