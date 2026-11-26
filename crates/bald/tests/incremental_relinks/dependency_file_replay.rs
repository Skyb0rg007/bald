//! `--dependency-file` across cached relinks: a Mach-O `-sectcreate` input
//! is listed and its new contents linked, and an ELF null link leaves the
//! file as the previous link wrote it.

use bald_test_support_base::elf_tools::tools_available;
use bald_test_support_host_tools::asm_links::AsmLinks;

#[test]
fn sectcreate_inputs_are_dependencies_and_relink_their_contents() {
    if !tools_available(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj_for("mac", "x86_64-apple-macos", &[], ".text\n.globl _main\n_main: ret\n");
    let args = [
        "-arch",
        "x86_64",
        "-platform_version",
        "macos",
        "11.0",
        "11.0",
        "-static",
        "-e",
        "_main",
        &object,
        "-sectcreate",
        "__DATA",
        "__payload",
        "payload",
        "--dependency-file=deps",
    ];
    let bald = t.bald("bald");
    for payload in ["first-payload", "other-payload"] {
        t.write("payload", payload);
        let image = t.link_to_ok(&bald, "out", &args, true);
        assert!(image.windows(payload.len()).any(|window| window == payload.as_bytes()), "{payload}");
        let dependencies = std::fs::read_to_string(t.path("deps")).unwrap();
        assert!(dependencies.contains("payload"), "{dependencies}");
        t.link_to_ok(&bald, "out", &args, true);
        assert_eq!(dependencies, std::fs::read_to_string(t.path("deps")).unwrap());
    }
}

#[test]
fn null_link_keeps_the_dependency_order() {
    if !tools_available(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    t.obj("z-last", ".data\n.quad 42\n");
    t.obj("a-first", ".data\n.quad 17\n");
    let args = ["--threads=1", "--stats", "z-last.o", "entry.o", "a-first.o", "--dependency-file=deps"];
    let bald = t.bald("bald");
    t.link_to_ok(&bald, "out", &args[..args.len() - 1], true);
    t.link_to_ok(&bald, "out", &args, true);
    let before = std::fs::read(t.path("deps")).unwrap();
    let output = t.link_to(&bald, "out", &args, true);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success() && stderr.contains("null-link"), "{stderr}");
    assert_eq!(before, std::fs::read(t.path("deps")).unwrap());
}
