#![cfg(target_os = "linux")]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_tools::available;
use std::path::Path;
use std::process::{Command, Output};

fn run(command: &mut Command) -> Output {
    command.output().unwrap()
}
fn checked(command: &mut Command) -> Output {
    let result = run(command);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    result
}
fn compile(dir: &Path, name: &str, source: &str, lto: bool) {
    std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
    let mut command = Command::new("gcc");
    command.current_dir(dir).args(["-O2", "-fcommon", "-c"]);
    if lto {
        command.arg("-flto");
    }
    checked(command.args([&format!("{name}.c"), "-o", &format!("{name}.o")]));
}
fn tools() -> bool {
    ["gcc", "ar"].into_iter().all(available)
}
fn link(dir: &Path, args: &[&str], bald: bool) -> Output {
    let mut command = Command::new("gcc");
    command.current_dir(dir).arg("-flto");
    if bald {
        command.arg(format!("-B{}/", dir.join("bin").display()));
    }
    run(command.args(args).args(["-o", "out"]).env("BALD_CACHE", "0"))
}
fn drivers(dir: &Path) {
    std::fs::create_dir(dir.join("bin")).unwrap();
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), dir.join("bin/ld")).unwrap();
}

#[test]
fn a_common_probe_and_a_later_extraction_claim_one_physical_member() {
    if !tools() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    drivers(dir);
    compile(dir, "common", "int counter;", false);
    compile(dir, "main", "#include <stdio.h>\nint foo(void); int main(void){printf(\"%d\\n\",foo());}", false);
    compile(dir, "member", "int counter; int foo(void){return ++counter+40;}", true);
    checked(Command::new("ar").current_dir(dir).args(["rcs", "lib.a", "member.o"]));
    for args in [["common.o", "lib.a", "main.o", "lib.a"], ["common.o", "main.o", "lib.a", "lib.a"]] {
        for bald in [false, true] {
            let result = link(dir, &args, bald);
            assert!(result.status.success(), "{args:?}, bald={bald}: {}", String::from_utf8_lossy(&result.stderr));
            assert_eq!(checked(&mut Command::new(dir.join("out"))).stdout, b"41\n");
        }
    }
    for bald in [false, true] {
        let args = ["main.o", "-Wl,--whole-archive", "lib.a", "-Wl,--no-whole-archive", "lib.a"];
        let result = link(dir, &args, bald);
        assert!(result.status.success(), "bald={bald}: {}", String::from_utf8_lossy(&result.stderr));
        assert_eq!(checked(&mut Command::new(dir.join("out"))).stdout, b"41\n");
    }
}

#[test]
fn distinct_same_named_members_remain_distinct_and_explicit_repeats_still_fail() {
    if !tools() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    drivers(dir);
    std::fs::create_dir(dir.join("first")).unwrap();
    std::fs::create_dir(dir.join("second")).unwrap();
    compile(dir, "first/member", "int counter; int foo(void){return 20;}", true);
    compile(dir, "second/member", "int counter; int bar(void){return 22;}", true);
    compile(
        dir,
        "main",
        "#include <stdio.h>\nint foo(void),bar(void); int main(void){printf(\"%d\\n\",foo()+bar());}",
        false,
    );
    checked(Command::new("ar").current_dir(dir).args(["qc", "twins.a", "first/member.o", "second/member.o"]));
    checked(Command::new("ar").current_dir(dir).args(["s", "twins.a"]));
    assert_eq!(checked(Command::new("ar").current_dir(dir).args(["t", "twins.a"])).stdout, b"member.o\nmember.o\n");
    for bald in [false, true] {
        let result = link(dir, &["main.o", "twins.a", "twins.a"], bald);
        assert!(result.status.success(), "bald={bald}: {}", String::from_utf8_lossy(&result.stderr));
        assert_eq!(checked(&mut Command::new(dir.join("out"))).stdout, b"42\n");
        for args in [
            &["main.o", "first/member.o", "second/member.o", "first/member.o"][..],
            &["main.o", "-Wl,--whole-archive", "twins.a", "twins.a", "-Wl,--no-whole-archive"][..],
        ] {
            let result = link(dir, args, bald);
            assert!(!result.status.success(), "an explicit repeated IR definition must be diagnosed");
            assert!(
                String::from_utf8_lossy(&result.stderr).contains("foo"),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
    }
}
