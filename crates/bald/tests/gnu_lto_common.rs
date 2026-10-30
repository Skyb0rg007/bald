#![cfg(target_os = "linux")]
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_elf::elf_harness::driver;
use std::process::Command;

fn compile(t: &TestDir, name: &str, source: &str, flags: &[&str]) {
    std::fs::write(t.path(&format!("{name}.c")), source).unwrap();
    output_ok(
        Command::new("gcc")
            .args(["-fcommon", "-O1", "-c"])
            .args(flags)
            .arg(t.path(&format!("{name}.c")))
            .arg("-o")
            .arg(t.path(&format!("{name}.o"))),
        "compile",
    );
}
fn archive(t: &TestDir, name: &str, object: &str) {
    output_ok(
        Command::new("ar")
            .arg("rcs")
            .arg(t.path(name))
            .arg(t.path(object)),
        "archive",
    );
}
fn run(t: &TestDir, inputs: &[&str], expected: &str) {
    let output = driver(t, "gcc")
        .arg("-flto")
        .arg("-Wl,--no-fork")
        .args(inputs.iter().map(|name| t.path(name)))
        .arg("-o")
        .arg(t.path("out"))
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = Command::new(t.path("out")).output().unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
}
#[test]
fn post_plugin_rescan_upgrades_late_common() {
    if !elf_x86_64_host() {
        return;
    }
    for ir_common in [false, true] {
        let t = TestDir::new();
        compile(
            &t,
            "main",
            r#"#include <stdio.h>
int u1(void); int u0(void) __attribute__((weak)); int main(){u1();printf(" u0=%d\n",u0?u0():-1);}"#,
            &["-flto"],
        );
        compile(&t, "u0", "int d2[2]={5}; int u0(void){return 7;}", &[]);
        compile(
            &t,
            "u1",
            r#"#include <stdio.h>
int d2[1]; int u1(void){printf("d2=%d",d2[0]);return 0;}"#,
            if ir_common { &["-flto"] } else { &[] },
        );
        archive(&t, "l0.a", "u0.o");
        archive(&t, "l1.a", "u1.o");
        run(
            &t,
            &["main.o", "l0.a", "l1.a"],
            "d2=5 u0=7
",
        );
    }
}
#[test]
fn gcc_ir_common_and_weak_definitions_extract_for_common() {
    if !elf_x86_64_host() {
        return;
    }
    for fat in [false, true] {
        for weak in [false, true] {
            for main_ir in [false, true] {
                let t = TestDir::new();
                compile(
                    &t,
                    "main",
                    r#"#include <stdio.h>
extern int d0[]; int u3(void) __attribute__((weak)); int main(){printf("%d %d\n",d0[0],u3?u3():-1);}"#,
                    if main_ir { &["-flto"] } else { &[] },
                );
                compile(&t, "common", "int d0[6];", &[]);
                compile(
                    &t,
                    "member",
                    if weak {
                        "__attribute__((weak)) int d0[5]={9}; int u3(void){return 3;}"
                    } else {
                        "int d0[5]; int u3(void){return 3;}"
                    },
                    if fat {
                        &["-flto", "-ffat-lto-objects"]
                    } else {
                        &["-flto"]
                    },
                );
                archive(&t, "lib.a", "member.o");
                run(
                    &t,
                    &["main.o", "common.o", "lib.a"],
                    "0 3
",
                );
            }
        }
    }
}
