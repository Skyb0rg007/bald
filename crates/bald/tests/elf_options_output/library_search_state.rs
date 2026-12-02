#![cfg(target_os = "linux")]
//! Library search directories, nested groups, `=` paths and the `-Bstatic`
//! state libraries found late inherit, compared with GNU ld 2.44 and LLD;
//! each bald link also matches its fresh incremental twin.

use bald_test_support_base::bald_as;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;

const PT_INTERP: u32 = 3;

/// `start.o`: `_start` exits with `foo()` when `call`, else with the hidden
/// `.data` word 42.
pub(crate) fn start(t: &AsmLinks, call: bool) -> String {
    let (body, data) = if call {
        ("call foo\nmov %eax,%edi\n", "")
    } else {
        ("mov value(%rip),%edi\n", ".data\n.globl value\n.hidden value\nvalue: .long 42\n.bss\n.lcomm scratch,16\n")
    };
    t.obj("start", &format!(".text\n.globl _start\n_start:\n{body}mov $60,%eax\nsyscall\n{data}"))
}

/// An archive at `relative` whose member's `foo` returns `value`.
fn archive(t: &AsmLinks, relative: &str, value: u32) -> String {
    let path = t.path(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let member = t.obj("member", &format!(".text\n.globl foo\nfoo: mov ${value},%eax\nret\n"));
    t.tool("llvm-ar", &["rcs", relative, &member]);
    path.display().to_string()
}

/// Link `args` into `reference` with GNU ld 2.44 (`mode` `bald`) or LLD
/// (`ld.lld`), requiring `success`.
pub(crate) fn reference(t: &AsmLinks, mode: &str, args: &[&str], success: bool) {
    let linker = if mode == "bald" { gnu_ld() } else { reference_lld_path(Flavor::LdLld) };
    let output = t.link_to(&linker, "reference", args, false);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.success(), success, "{mode} reference {args:?}:\n{stderr}");
}

/// bald as `mode` links `args` warm into `out` and fresh, requiring `success`.
pub(crate) fn compare(t: &AsmLinks, mode: &str, args: &[&str], success: bool) {
    t.incremental_pair(&t.bald(if mode == "bald" { "ld.bfd" } else { mode }), args, success);
}

/// Whether the reference GNU ld's default directories are sysroot-relative.
fn gnu_searches_the_sysroot() -> bool {
    let output = Command::new(gnu_ld()).arg("--verbose").output().unwrap();
    let found = String::from_utf8_lossy(&output.stdout).contains("SEARCH_DIR(\"=");
    if !found {
        eprintln!("skipping: GNU ld 2.44 has no sysroot-relative default directories; checking bald alone");
    }
    found
}

/// bald links `args` warm into `out` and fresh into `fresh/out`, which must
/// match.
fn native_pair(t: &AsmLinks, args: &[OsString]) -> Vec<u8> {
    std::fs::create_dir_all(t.path("fresh")).unwrap();
    let [warm, fresh] = [("out", true), ("fresh/out", false)].map(|(output, warm)| {
        let mut command = Command::new(t.bald("ld.bfd"));
        command.current_dir(t.path("")).args(["--no-fork", "--incremental", "-o", output]).args(args);
        if warm {
            command.arg("--stats").env("BALD_CACHE", t.path("cache"));
        } else {
            command.env("BALD_CACHE", "0");
        }
        let result = command.output().unwrap();
        assert!(result.status.success(), "{args:?}:\n{}", String::from_utf8_lossy(&result.stderr));
        std::fs::read(t.path(output)).unwrap()
    });
    assert!(warm == fresh, "{args:?}: warm output differs from fresh");
    warm
}

/// GNU ld searches its default directories under `--sysroot` after the
/// `-L` ones and not at all under `-nostdlib`; LLD has no default
/// directories. An unprefixed cross link finds the target's multiarch
/// directory under the sysroot, also for an input with a non-UTF-8 name.
#[test]
fn default_library_directories_follow_user_paths() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-ar"], true) else { return };
    let gnu = gnu_searches_the_sysroot();
    let main = start(&t, true);
    archive(&t, "sdk/usr/lib/libfoo.a", 42);
    let sysroot = format!("--sysroot={}", t.path("sdk").display());
    let flags = [main.as_str(), "-static", &sysroot, "-lfoo"];
    if gnu {
        reference(&t, "bald", &flags, true);
        assert_eq!(t.exit_code("reference"), Some(42));
    }
    compare(&t, "bald", &flags, true);
    assert_eq!(t.exit_code("out"), Some(42));
    let nostdlib = [&flags[..], &["-nostdlib"]].concat();
    compare(&t, "bald", &nostdlib, false);
    if gnu {
        reference(&t, "bald", &nostdlib, false);
    }
    let user = format!("-L{}", t.path("user").display());
    for value in [11, 27] {
        archive(&t, "user/libfoo.a", value);
        let chosen = [&flags[..], &[user.as_str()]].concat();
        if gnu {
            reference(&t, "bald", &chosen, true);
            assert_eq!(t.exit_code("reference"), Some(value as i32));
        }
        compare(&t, "bald", &chosen, true);
        assert_eq!(t.exit_code("out"), Some(value as i32));
    }
    reference(&t, "ld.lld", &flags, false);
    compare(&t, "ld.lld", &flags, false);

    let cross = t.obj_for("arm-main", "aarch64-linux-gnu", &[], ".text\n.globl _start\n_start: bl foo\nret\n");
    let member = t.obj_for("arm-member", "aarch64-linux-gnu", &[], ".text\n.globl foo\nfoo: ret\n");
    std::fs::create_dir_all(t.path("sdk/usr/lib/aarch64-linux-gnu")).unwrap();
    t.tool("llvm-ar", &["rcs", "sdk/usr/lib/aarch64-linux-gnu/libfoo.a", &member]);
    let native = OsStr::from_bytes(b"arm-main\xff.o");
    std::fs::copy(t.path(&cross), t.path("").join(native)).unwrap();
    let library_dir = format!("-L{}", t.path("sdk/usr/lib/aarch64-linux-gnu").display());
    let lld = Command::new(reference_lld_path(Flavor::LdLld))
        .current_dir(t.path(""))
        .args(["-m", "aarch64linux", &library_dir, &sysroot, "-lfoo", "-o", "reference"])
        .arg(native)
        .output()
        .unwrap();
    assert!(lld.status.success(), "{}", String::from_utf8_lossy(&lld.stderr));
    let args = [native.to_owned(), sysroot.into(), "-lfoo".into()];
    let image = native_pair(&t, &args);
    assert_eq!(u16::from_le_bytes([image[18], image[19]]), 183);
}

/// GNU ld rescans an outer group after the group nested in it, closed or
/// left open at the end of the command line; LLD refuses the nesting.
#[test]
fn nested_groups_rescan_the_outer_group() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-ar"], true) else { return };
    let main = start(&t, true);
    for (name, body) in [("a", "foo: jmp bar"), ("b", "bar: jmp baz"), ("c", "baz: mov $42,%eax\nret")] {
        let symbol = &body[..3];
        let object = t.obj(name, &format!(".text\n.globl {symbol}\n{body}\n"));
        t.tool("llvm-ar", &["rcs", &format!("{name}.a"), &object]);
    }
    let open = [main.as_str(), "-static", "--start-group", "c.a", "--start-group", "a.a", "b.a", "--end-group"];
    for flags in [[&open[..], &["--end-group"]].concat(), open.to_vec()] {
        reference(&t, "bald", &flags, true);
        compare(&t, "bald", &flags, true);
        assert_eq!((t.exit_code("reference"), t.exit_code("out")), (Some(42), Some(42)), "{flags:?}");
    }
    reference(&t, "ld.lld", &open, false);
    compare(&t, "ld.lld", &open, false);
}

/// Libraries GCC's LTO plugin adds after the inputs inherit the final
/// `-Bstatic`: the link takes `libc.a`, no shared library and no
/// interpreter, with GNU ld and with bald as GCC's `ld`.
#[test]
fn plugin_libraries_inherit_the_final_bstatic() {
    let Some(t) = AsmLinks::ready(&["gcc"], false) else { return };
    let plugin = t.tool("gcc", &["--print-file-name=liblto_plugin.so"]);
    if !Path::new(plugin.trim()).is_file() {
        eprintln!("skipping: GCC has no linker plugin");
        return;
    }
    let source =
        "char buf[4096];\nint main(int c, char **v) {\nfor (int i=0;i<4096;i++) buf[i]=c; return buf[100]+2; }\n";
    let object = t.compile("gcc", "plugin.c", &["-O2", "-flto"], source);
    std::fs::create_dir(t.path("toolchain")).unwrap();
    bald_as(&t.path("toolchain"), "ld");
    let toolchain = format!("-B{}/", t.path("toolchain").display());
    for (output, driver) in [("plugin-reference", None), ("plugin-candidate", Some(toolchain.as_str()))] {
        let args = ["-O2", "-flto", "-no-pie", "-static-libgcc", "-o", output, &object, "-Wl,-Bstatic", "-Wl,--trace"];
        let result = t.run_ok(Path::new("gcc"), &[driver.as_slice(), &args].concat());
        let trace = [result.stdout, result.stderr].concat();
        let trace = String::from_utf8_lossy(&trace);
        assert!(trace.contains("libc.a") && !trace.contains(".so"), "{output}:\n{trace}");
        assert!(Image::read(&t.path(output)).segments.iter().all(|segment| segment.kind != PT_INTERP), "{output}");
        assert_eq!(t.exit_code(output), Some(3), "{output}");
    }
}

/// GNU ld ignores `.deplibs`; LLD is the reference for this extension of
/// bald's GNU driver. A dependent library follows the `-Bstatic` state
/// after the last input, toggled either way.
#[test]
fn dependent_libraries_use_the_final_search_state() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-ar"], true) else { return };
    let main = t.obj(
        "dependent",
        ".text\n.globl _start\n_start: call foo\nmov %eax,%edi\nmov $60,%eax\nsyscall\n\
         .section .deplibs,\"MS\",@llvm_dependent_libraries,1\n.asciz \"foo\"\n",
    );
    let object = t.obj("dynamic", ".text\n.globl foo\nfoo: mov $99,%eax\nret\n");
    t.run_ok(&gnu_ld(), &["-shared", &object, "-o", "libfoo.so"]);
    archive(&t, "libfoo.a", 11);
    let search = format!("-L{}", t.path("").display());
    let cases: [(&[&str], &[&str], bool); 3] = [
        (&[], &["-Bstatic"], false),
        (&["-Bstatic"], &["-Bdynamic"], true),
        (&[], &["--push-state", "-Bstatic", "--pop-state"], true),
    ];
    for (prefix, suffix, dynamic) in cases {
        let args = [prefix, &[main.as_str(), search.as_str()], suffix].concat();
        reference(&t, "ld.lld", &args, true);
        for mode in [None, Some("bald"), Some("ld.lld")] {
            if let Some(mode) = mode {
                compare(&t, mode, &args, true);
            }
            let image = if mode.is_some() { "out" } else { "reference" };
            assert_eq!(Image::read(&t.path(image)).has(".dynamic"), dynamic, "{mode:?} {args:?}");
            if !dynamic {
                assert_eq!(t.exit_code(image), Some(11), "{mode:?} {args:?}");
            }
        }
    }
}

/// With an empty `--sysroot=`, `=` paths stay absolute, in `-L=`, as a
/// positional input and in a script's `INPUT`. LLVM 23 lacks GNU's
/// positional `=...` spelling, so GNU ld stays its reference.
#[test]
fn empty_sysroot_keeps_equals_paths_absolute() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-ar"], true) else { return };
    let main = start(&t, true);
    let library = archive(&t, "libraries/libfoo.a", 42);
    t.write("inputs.ld", &format!("INPUT(={library})\n"));
    let directory = format!("-L={}", Path::new(&library).parent().unwrap().display());
    let positional = format!("={library}");
    let cases: [&[&str]; 3] = [
        &[main.as_str(), "--sysroot=", directory.as_str(), "-lfoo"],
        &[main.as_str(), positional.as_str(), "--sysroot="],
        &[main.as_str(), "inputs.ld", "--sysroot="],
    ];
    for mode in ["bald", "ld.lld"] {
        for args in cases {
            let oracle = if args.contains(&positional.as_str()) { "bald" } else { mode };
            reference(&t, oracle, args, true);
            compare(&t, mode, args, true);
            assert_eq!((t.exit_code("reference"), t.exit_code("out")), (Some(42), Some(42)), "{mode} {args:?}");
        }
    }
}
