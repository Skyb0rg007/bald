#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{bald_ok, readelf_stdout};
use bald_test_support_base::fs::make_file_link;
use std::process::Command;

#[test]
fn tbss_only_insert_does_not_plan_empty_relro() {
    let mut t = TestDir::new();
    let object = t.obj(
        "tls.s",
        ".globl _start\n_start: ret\n.section .tbss,\"awT\",@nobits\n.zero 8\n",
        &[],
    );
    let script = t.path("insert.ld");
    for direction in ["AFTER", "BEFORE"] {
        std::fs::write(
            &script,
            format!("SECTIONS {{ .xx : {{ *(.xx) }} }} INSERT {direction} .text;"),
        )
        .unwrap();
        let image = t.path("tls");
        output_ok(
            Command::new(bald_executable())
                .arg("--no-fork")
                .arg(&object)
                .arg("-T")
                .arg(&script)
                .arg("-o")
                .arg(&image),
            "TLS-only INSERT",
        );
        let headers = readelf_stdout(&["-Wl"], &image);
        assert!(headers.contains("TLS"));
        assert!(!headers.contains("GNU_RELRO"));
    }
}

#[test]
fn dropped_provider_respects_unresolved_action() {
    let mut t = TestDir::new();
    let libobj = t.obj(
        "lib.s",
        ".data\n.globl s0\n.type s0,@object\n.size s0,8\ns0: .quad 7\n",
        &[],
    );
    let lib = t.path("lib.so");
    bald_ok(&lib, &["-shared"], &[&libobj]);
    let object = t.obj(
        "main.s",
        ".globl _start\n_start: mov $60,%eax; mov $s0,%rdi; syscall\n",
        &[],
    );
    for flags in [
        vec!["--warn-unresolved-symbols"],
        vec!["--unresolved-symbols=ignore-all"],
        vec![],
    ] {
        let image = t.path("image");
        let result = Command::new(bald_executable())
            .args(["--no-fork", "--as-needed"])
            .arg(&lib)
            .arg(&object)
            .args(&flags)
            .arg("-o")
            .arg(&image)
            .output()
            .unwrap();
        assert_eq!(
            result.status.success(),
            !flags.is_empty(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        if flags.contains(&"--warn-unresolved-symbols") {
            assert!(String::from_utf8_lossy(&result.stderr).contains("warning"));
        }
        if !flags.is_empty() {
            assert_eq!(Command::new(&image).status().unwrap().code(), Some(0));
        }
    }
}

#[test]
fn weak_versioned_dropped_provider_is_zero_only_in_gnu_executable() {
    let mut t = TestDir::new();
    let libobj = t.obj(
        "lib.s",
        ".data\n.globl s0\n.type s0,@object\n.size s0,8\ns0: .quad 7\n",
        &[],
    );
    let script = t.path("version.ld");
    std::fs::write(&script, "V1 { global: s0; };").unwrap();
    let lib = t.path("lib.so");
    output_ok(
        Command::new(bald_executable())
            .arg("-shared")
            .arg(&libobj)
            .arg("--version-script")
            .arg(&script)
            .arg("-o")
            .arg(&lib),
        "versioned library",
    );
    let object = t.obj("main.s", ".globl _start\n_start: mov $60,%eax; mov p(%rip),%rdi; syscall\n.data\np: .quad s0_v\n.weak s0_v\n.symver s0_v,s0@V1\n", &[]);
    for lld in [false, true] {
        let driver = t.path(if lld { "ld.lld" } else { "ld" });
        make_file_link(bald_executable(), &driver).unwrap();
        for flags in [vec![], vec!["-pie"], vec!["-shared"]] {
            let image = t.path("image");
            let result = Command::new(&driver)
                .args(["--no-fork", "--dynamic-linker=/lib64/ld-linux-x86-64.so.2"])
                .arg(&object)
                .arg("--as-needed")
                .arg(&lib)
                .args(&flags)
                .arg("-o")
                .arg(&image)
                .output()
                .unwrap();
            assert_eq!(
                result.status.success(),
                !lld && !flags.contains(&"-shared"),
                "lld={lld} {flags:?}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            if result.status.success() {
                assert!(!readelf_stdout(&["-Wd"], &image).contains("NEEDED"));
                assert_eq!(Command::new(&image).status().unwrap().code(), Some(0));
            }
        }
    }
}

#[test]
fn wrapped_demand_does_not_extract_dropped_library_dependencies() {
    let mut t = TestDir::new();
    let libobj = t.obj("lib.s", ".data\n.globl s0\ns0: .quad s1\n", &[]);
    let lib = t.path("lib.so");
    bald_ok(&lib, &["-shared"], &[&libobj]);
    let member = t.obj("member.s", ".data\n.globl s1,s3\ns1: .quad 1\ns3: .quad 4\n.section .init_array,\"aw\"\n.quad ctor\n.text\nctor: ret\n", &[]);
    let archive = t.path("lib.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&archive).arg(&member),
        "archive",
    );
    let object = t.obj("main.s", ".globl _start\n_start: mov $60,%eax; mov $s0,%rdi; mov (%rdi),%rdi; syscall\n.data\n.globl __wrap_s0,s3\n__wrap_s0: .quad 9\ns3: .quad 3\n", &[]);
    let image = t.path("image");
    output_ok(
        Command::new(bald_executable())
            .args(["--no-fork", "--wrap=s0"])
            .arg(&object)
            .arg("--as-needed")
            .arg(&lib)
            .arg(&archive)
            .arg("-o")
            .arg(&image),
        "wrapped demand",
    );
    assert!(
        !readelf_stdout(&["-Ws"], &image)
            .lines()
            .any(|line| line.split_whitespace().last() == Some("s1"))
    );
    assert_eq!(Command::new(&image).status().unwrap().code(), Some(9));
}

#[test]
fn real_wrap_demand_keeps_provider_and_extracts_its_dependencies() {
    let mut t = TestDir::new();
    let libobj = t.obj("lib.s", ".data\n.globl s0\ns0: .quad s1\n", &[]);
    let lib = t.path("libreal.so");
    bald_ok(&lib, &["-shared"], &[&libobj]);
    let member = t.obj("member.s", ".data\n.globl s1\ns1: .quad 1\n", &[]);
    let archive = t.path("lib.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&archive).arg(&member),
        "archive",
    );
    let object = t.obj(
        "main.s",
        ".globl _start\n_start: mov __real_s0@GOTPCREL(%rip),%rdi; mov $60,%eax; syscall\n",
        &[],
    );
    let image = t.path("image");
    output_ok(
        Command::new(bald_executable())
            .args(["--no-fork", "--wrap=s0"])
            .arg(&object)
            .arg("--as-needed")
            .arg(&lib)
            .arg(&archive)
            .arg("-o")
            .arg(&image),
        "real wrapped demand",
    );
    assert!(readelf_stdout(&["-Wd"], &image).contains("NEEDED"));
    assert!(
        readelf_stdout(&["-Ws"], &image)
            .lines()
            .any(|line| line.split_whitespace().last() == Some("s1"))
    );
}

#[test]
fn dropped_provider_warns_in_pie_and_no_undefined_shared_output() {
    let mut t = TestDir::new();
    let libobj = t.obj(
        "lib.s",
        ".data\n.globl s0\n.type s0,@object\n.size s0,8\ns0: .quad 7\n",
        &[],
    );
    let lib = t.path("lib.so");
    bald_ok(&lib, &["-shared"], &[&libobj]);
    let object = t.obj(
        "main.s",
        ".globl _start\n_start: mov $60,%eax; mov s0@GOTPCREL(%rip),%rdi; syscall\n",
        &[],
    );
    for flags in [vec!["-pie"], vec!["-shared", "--no-undefined"]] {
        let image = t.path("image");
        let result = output_ok(
            Command::new(bald_executable())
                .args(["--no-fork", "--as-needed", "--warn-unresolved-symbols"])
                .arg(&lib)
                .arg(&object)
                .args(&flags)
                .arg("-o")
                .arg(&image),
            "warn about dropped provider",
        );
        assert!(String::from_utf8_lossy(&result.stderr).contains("warning"));
        assert!(!readelf_stdout(&["-Wd"], &image).contains("NEEDED"));
        if flags == ["-pie"] {
            assert_eq!(Command::new(&image).status().unwrap().code(), Some(0));
        }
    }
}
