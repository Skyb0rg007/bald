#![cfg(target_os = "linux")]
use bald_test_support_base::{
    bald_executable,
    elf_core::{TestDir, output_ok},
};
use std::{path::Path, process::Command};

fn link(t: &TestDir, ld: &Path, output: &str) -> String {
    output_ok(
        Command::new("clang")
            .current_dir(t.dir.path())
            .env("BALD_CACHE", "0")
            .arg(format!("--ld-path={}", ld.display()))
            .args(["-flto", "main.o", "common.o", "lib.a", "-o", output]),
        "link COMMON control",
    );
    String::from_utf8(output_ok(&mut Command::new(t.path(output)), "run COMMON control").stdout).unwrap()
}

#[test]
fn native_and_llvm_common_controls_preserve_optional_references_including_opaque_tables() {
    for (compiler, mode) in [("gcc", "-fno-lto"), ("clang", "-flto")] {
        for weak in [false, true] {
            for missing in [false, true] {
                if compiler == "gcc" && missing {
                    continue;
                }
                let t = TestDir::new();
                std::fs::write(t.path("main.c"), "#include <stdio.h>\nextern int d0[];int u3(void) __attribute__((weak));int main(void){printf(\"%d %d\\n\",d0[0],u3?u3():-1);return 0;}\n").unwrap();
                std::fs::write(t.path("common.c"), "int d0[6];\n").unwrap();
                for stem in ["main", "common"] {
                    output_ok(
                        Command::new("gcc").current_dir(t.dir.path()).args([
                            "-O1",
                            "-fcommon",
                            "-c",
                            &format!("{stem}.c"),
                            "-o",
                            &format!("{stem}.o"),
                        ]),
                        "compile native inputs",
                    );
                }
                let data = if weak { "__attribute__((weak)) int d0[5]={9};" } else { "int d0[5];" };
                let constructor = if compiler == "gcc" {
                    "__attribute__((constructor)) static void c(void){puts(\"unexpected member\");}\n"
                } else {
                    ""
                };
                std::fs::write(
                    t.path("member.c"),
                    format!("#include <stdio.h>\n{data}\nint u3(void){{return 3;}}\n{constructor}"),
                )
                .unwrap();
                output_ok(
                    Command::new(compiler)
                        .current_dir(t.dir.path())
                        .args(["-O1", "-fcommon", mode, "-c", "member.c", "-o", "member.o"]),
                    "compile member",
                );
                if missing {
                    let data = std::fs::read(t.path("member.o")).unwrap();
                    let changed = bald_llvm_irsymtab::bitstream::without_symbol_tables(&data).unwrap().unwrap();
                    std::fs::write(t.path("member.o"), changed).unwrap();
                }
                output_ok(
                    Command::new(if compiler == "clang" { "llvm-ar" } else { "ar" })
                        .current_dir(t.dir.path())
                        .args(["rcs", "lib.a", "member.o"]),
                    "archive",
                );
                let reference = link(&t, Path::new("/usr/bin/ld"), "ref");
                assert_eq!(reference, "0 -1\n", "{compiler} weak={weak} missing={missing}");
                let ld = t.path("ld");
                std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
                assert_eq!(link(&t, &ld, "out"), reference, "{compiler} weak={weak} missing={missing}");
            }
        }
    }
}
