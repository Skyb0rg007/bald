#![cfg(not(windows))]
use bald_test_support_base::{
    bald_executable,
    elf_core::{TestDir, elf_x86_64_host, output_ok},
    elf_tools::readelf_stdout,
};
use std::process::Command;
fn link(t: &TestDir, name: &str, args: &[&str], lld: bool) {
    let mut cmd = Command::new(bald_executable());
    // Personality is selected by argv[0].
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.arg0(if lld { "ld.lld" } else { "ld" });
    }
    output_ok(
        cmd.current_dir(t.dir.path()).args(args).arg("-o").arg(name),
        "wrap link",
    );
}
#[test]
fn partial_wrap_keeps_synthetic_undefined() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".text\n.globl xf,caller\nxf: ret\ncaller: call xf\nret\n",
        &[],
    );
    link(&t, "partial.o", &["-r", "--wrap=xf", "m.o"], true);
    let syms = readelf_stdout(&["-sW"], &t.path("partial.o"));
    assert!(
        syms.lines()
            .any(|l| l.contains("UND") && l.ends_with("__wrap_xf")),
        "{syms}"
    );
    let rels = readelf_stdout(&["-rW"], &t.path("partial.o"));
    assert!(rels.contains("__wrap_xf"), "{rels}");
}
#[test]
fn forced_wrapped_demand_keeps_as_needed_library() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("w.s", ".text\n.globl __wrap_xf\n__wrap_xf: ret\n", &[]);
    link(&t, "libw.so", &["-shared", "w.o"], false);
    t.compile("m.s", ".text\n.globl _start\n_start: call xf\nret\n", &[]);
    for lld in [false, true] {
        link(
            &t,
            "exe",
            &[
                "m.o",
                "--wrap=xf",
                "-u",
                "__wrap_xf",
                "--as-needed",
                "./libw.so",
            ],
            lld,
        );
        let dynamic = readelf_stdout(&["-dW"], &t.path("exe"));
        assert!(dynamic.contains("libw.so"), "{dynamic}");
    }
}
#[test]
fn gnu_shared_wrap_extracts_archive_provider() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("u.s", ".text\n.globl u\nu: call xf\nret\n", &[]);
    link(&t, "libu.so", &["-shared", "u.o"], false);
    t.compile("w.s", ".text\n.globl __wrap_xf\n__wrap_xf: ret\n", &[]);
    output_ok(
        Command::new("ar")
            .current_dir(t.dir.path())
            .args(["crs", "libw.a", "w.o"]),
        "archive",
    );
    t.compile("m.s", ".text\n.globl _start\n_start: call u\nret\n", &[]);
    link(
        &t,
        "exe",
        &["m.o", "./libu.so", "libw.a", "--wrap=xf"],
        false,
    );
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &t.path("exe"));
    assert!(
        syms.lines()
            .any(|l| !l.contains("UND") && l.ends_with("__wrap_xf")),
        "{syms}"
    );
}
#[test]
fn versioned_object_exports_original_wrapped_definition() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("u.s", ".data\n.globl value\nvalue: .quad xf\n", &[]);
    link(&t, "libu.so", &["-shared", "u.o"], false);
    t.compile("m.s", ".data\n.globl xf,__wrap_xf\nxf: .quad 10\n__wrap_xf: .quad 20\n.globl unrelated\nunrelated: .quad 1\n.symver unrelated,unrelated@V1\n.text\n.globl _start\n_start: ret\n", &[]);
    link(&t, "exe", &["m.o", "./libu.so", "--wrap=xf"], true);
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &t.path("exe"));
    assert!(
        syms.lines()
            .any(|l| !l.contains("UND") && l.ends_with(" xf")),
        "{syms}"
    );
}
#[test]
fn lld_wrapped_original_is_not_a_dynamic_demand() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".text\n.globl call\ncall: jmp xf@PLT\n.globl __wrap_xf\n__wrap_xf: ret\n",
        &[],
    );
    t.compile("x.s", ".text\n.globl xf\nxf: ret\n", &[]);
    link(&t, "libx.so", &["-shared", "x.o"], true);
    link(
        &t,
        "libm.so",
        &["-shared", "m.o", "--wrap=xf", "--as-needed", "./libx.so"],
        true,
    );
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &t.path("libm.so"));
    assert!(!syms.lines().any(|l| l.ends_with(" xf")), "{syms}");
    let dynamic = readelf_stdout(&["-dW"], &t.path("libm.so"));
    assert!(!dynamic.contains("NEEDED"), "{dynamic}");
}
#[test]
fn lld_wrapper_binding_uses_extracted_definition() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".data\n.weak xf\nxf: .quad 1\n.text\n.globl _start\n_start: call other\nret\n",
        &[],
    );
    t.compile(
        "a.s",
        ".data\n.globl xf\nxf: .quad 2\n.text\n.globl other\nother: ret\n",
        &[],
    );
    t.compile("w.s", ".data\n.globl __wrap_xf\n__wrap_xf: .quad 3\n", &[]);
    output_ok(
        Command::new("ar")
            .current_dir(t.dir.path())
            .args(["crs", "liba.a", "a.o", "w.o"]),
        "archive",
    );
    link(&t, "exe", &["m.o", "liba.a", "--wrap=xf"], true);
    let syms = readelf_stdout(&["-sW"], &t.path("exe"));
    assert!(
        syms.lines()
            .any(|l| !l.contains("UND") && l.ends_with(" __wrap_xf")),
        "{syms}"
    );
}
#[test]
fn weak_real_reference_extracts_original_archive_member() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".data\n.weak __real_xf\n.globl probe\nprobe: .quad __real_xf\n",
        &[],
    );
    t.compile("x.s", ".text\n.globl xf\nxf: ret\n", &[]);
    output_ok(
        Command::new("ar")
            .current_dir(t.dir.path())
            .args(["crs", "libx.a", "x.o"]),
        "archive",
    );
    link(
        &t,
        "libm.so",
        &["-shared", "m.o", "libx.a", "--wrap=xf"],
        true,
    );
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &t.path("libm.so"));
    assert!(
        syms.lines()
            .any(|l| !l.contains("UND") && l.contains("WEAK") && l.ends_with(" xf")),
        "{syms}"
    );
}
#[test]
fn needed_library_demands_precede_following_archive_weak_definition() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("u.s", ".data\n.globl needed\nneeded: .quad xf\n", &[]);
    link(&t, "libu.so", &["-shared", "u.o"], false);
    t.compile(
        "m.s",
        ".text\n.globl _start\n_start: ret\n.data\n.quad needed, other\n",
        &[],
    );
    t.compile(
        "a.s",
        ".data\n.globl xf, marker\nxf: .quad 2\nmarker: .quad 3\n",
        &[],
    );
    t.compile(
        "b.s",
        ".data\n.weak xf\nxf: .quad 1\n.globl other\nother: .quad 4\n",
        &[],
    );
    output_ok(
        Command::new("ar")
            .current_dir(t.dir.path())
            .args(["crs", "liba.a", "a.o", "b.o"]),
        "archive",
    );
    for group in [false, true] {
        let mut args = vec!["m.o"];
        if group {
            args.push("--start-group");
        }
        args.extend(["--as-needed", "./libu.so", "liba.a"]);
        if group {
            args.push("--end-group");
        }
        link(&t, "exe", &args, false);
        let syms = readelf_stdout(&["-sW"], &t.path("exe"));
        assert!(syms.lines().any(|l| l.ends_with(" marker")), "{syms}");
    }
}
#[test]
fn overlapping_wraps_follow_personality_precedence() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".text\n.globl _start\n_start: call __real_xf\nmov %eax,%edi\nmov $60,%eax\nsyscall\n",
        &[],
    );
    t.compile("d.s", ".text\n.globl xf,__wrap_xf,__wrap___real_xf\nxf: mov $6,%eax\nret\n__wrap_xf: mov $100,%eax\nret\n__wrap___real_xf: mov $55,%eax\nret\n", &[]);
    for lld in [false, true] {
        for real_first in [false, true] {
            let options = if real_first {
                ["--wrap=__real_xf", "--wrap=xf"]
            } else {
                ["--wrap=xf", "--wrap=__real_xf"]
            };
            link(&t, "exe", &["m.o", "d.o", options[0], options[1]], lld);
            assert_eq!(
                Command::new(t.path("exe")).status().unwrap().code(),
                Some(if lld && real_first { 6 } else { 55 })
            );
        }
    }
}

#[test]
fn weak_shared_real_reference_extracts_original_member() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "u.s",
        ".data\n.weak __real_xf\n.globl probe\nprobe: .quad __real_xf\n",
        &[],
    );
    link(&t, "libu.so", &["-shared", "u.o"], true);
    t.compile(
        "x.s",
        ".text\n.globl xf,marker\nxf: ret\nmarker: ret\n",
        &[],
    );
    output_ok(
        Command::new("ar")
            .current_dir(t.dir.path())
            .args(["crs", "libx.a", "x.o"]),
        "archive",
    );
    link(
        &t,
        "libm.so",
        &["-shared", "./libu.so", "libx.a", "--wrap=xf"],
        true,
    );
    let syms = readelf_stdout(&["-sW"], &t.path("libm.so"));
    assert!(
        syms.lines()
            .any(|l| !l.contains("UND") && l.ends_with(" marker")),
        "{syms}"
    );
}
#[test]
fn lld_extracted_weak_original_does_not_fetch_strong_wrapper() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("d.s", ".data\n.globl xf\nxf: .quad 1\n", &[]);
    link(&t, "libd.so", &["-shared", "d.o"], true);
    t.compile(
        "m.s",
        ".text\n.globl _start\n_start: call other\nret\n",
        &[],
    );
    t.compile(
        "a.s",
        ".data\n.weak xf\nxf: .quad 2\n.text\n.globl other\nother: ret\n",
        &[],
    );
    t.compile(
        "w.s",
        ".data\n.globl __wrap_xf,marker\n__wrap_xf: .quad 3\nmarker: .quad 4\n",
        &[],
    );
    output_ok(
        Command::new("ar")
            .current_dir(t.dir.path())
            .args(["crs", "liba.a", "a.o", "w.o"]),
        "archive",
    );
    link(
        &t,
        "exe",
        &["m.o", "liba.a", "./libd.so", "--wrap=xf"],
        true,
    );
    let syms = readelf_stdout(&["-sW"], &t.path("exe"));
    assert!(!syms.lines().any(|l| l.ends_with(" marker")), "{syms}");
}

#[test]
fn lld_wrapped_provide_uses_wrapper_definition_state() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".text\n.globl _start,xf\n_start: call xf\nret\nxf: ret\n",
        &[],
    );
    std::fs::write(t.path("s.ld"), "PROVIDE(xf = 123);").unwrap();
    link(&t, "out", &["--wrap=xf", "-T", "s.ld", "m.o"], true);
    let syms = readelf_stdout(&["-sW"], &t.path("out"));
    assert!(
        syms.lines()
            .any(|line| line.contains("000000000000007b") && line.ends_with(" __wrap_xf")),
        "{syms}"
    );
}

#[test]
fn lld_default_version_definition_blocks_provide() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".text\n.globl _start,impl\n_start: ret\nimpl: ret\n.symver impl,xf@@V\n.data\n.quad xf\n",
        &[],
    );
    std::fs::write(t.path("s.ld"), "PROVIDE(xf = 123);").unwrap();
    std::fs::write(t.path("v.map"), "V { global: xf; };").unwrap();
    for args in [
        vec!["-T", "s.ld", "m.o"],
        vec!["-shared", "--version-script=v.map", "-T", "s.ld", "m.o"],
    ] {
        link(&t, "out", &args, true);
        let syms = readelf_stdout(&["-sW"], &t.path("out"));
        assert!(
            !syms
                .lines()
                .any(|line| line.contains("000000000000007b") && line.ends_with(" xf")),
            "{syms}"
        );
    }
}

#[test]
fn lld_extracted_default_version_blocks_provide() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "m.s",
        ".text\n.globl _start\n_start: call needed\nret\n.data\n.quad xf\n",
        &[],
    );
    let member = t.compile(
        "v.s",
        ".text\n.globl needed,impl\nneeded: ret\nimpl: ret\n.symver impl,xf@@V\n",
        &[],
    );
    t.archive("libv.a", &[&member], "crs");
    std::fs::write(t.path("s.ld"), "PROVIDE(xf = 123);").unwrap();
    link(&t, "out", &["-T", "s.ld", "m.o", "libv.a"], true);
    let syms = readelf_stdout(&["-sW"], &t.path("out"));
    assert!(
        !syms
            .lines()
            .any(|line| line.contains("000000000000007b") && line.ends_with(" xf")),
        "{syms}"
    );
}

#[test]
fn shared_symver_own_node_matches_only_base() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "v.s",
        ".text\n.globl impl,plain\nimpl: ret\nplain: ret\n.symver impl,api@V\n",
        &[],
    );
    for lld in [false, true] {
        for (pattern, exported) in [("\"api@V\"", false), ("api", true)] {
            std::fs::write(
                t.path("v.map"),
                format!("V {{ global: {pattern}; plain; local: *; }};"),
            )
            .unwrap();
            link(
                &t,
                "out.so",
                &["-shared", "--version-script=v.map", "v.o"],
                lld,
            );
            let syms = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out.so"));
            assert_eq!(
                syms.lines().any(|line| line.ends_with(" api@V")),
                exported,
                "{lld} {pattern}: {syms}"
            );
        }
    }
}
