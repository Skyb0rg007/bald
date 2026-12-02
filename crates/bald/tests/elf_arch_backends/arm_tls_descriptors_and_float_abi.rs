#![cfg(target_os = "linux")]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::cross::{Cross, Ld};
use bald_test_support_base::elf_core::TestDir;
use std::process::Command;

fn arm() -> Option<Cross> {
    Cross::glibc(
        "arm-linux-gnueabihf-",
        &["qemu-arm-static", "qemu-arm"],
        "/usr/arm-linux-gnueabihf",
        false,
        "skipping: no ARM hard-float compiler, sysroot or emulator",
    )
}

#[test]
fn weak_arm_tls_descriptors_match_gnu_in_both_instruction_sets_and_image_kinds() {
    let Some(mut c) = arm() else { return };
    c.env.push(("BALD_CACHE", "0".into()));
    c.write(
        "hook.c",
        "#include <stdio.h>\nextern __thread int hook __attribute__((weak));\n\
         __thread int own = 5;\nint main(void) {\n\
         if (&hook) printf(\"present %d\\n\", hook);\n\
         else printf(\"absent %d\\n\", own); return 0; }\n",
    );
    c.write("defined.c", "__thread int hook = 23;\n");
    c.cc(&["-O2", "-c", "defined.c", "-o", "defined.o"]);
    c.gnu(&["-shared", "-fPIC", "defined.c", "-o", "libhook.so"]);
    for instruction_set in ["-marm", "-mthumb"] {
        c.cc(&["-O2", instruction_set, "-fPIC", "-mtls-dialect=gnu2", "-c", "hook.c", "-o", "hook.o"]);
        for kind in ["-pie", "-no-pie"] {
            for defined in [false, true] {
                let name = format!("hook{instruction_set}{kind}-{defined}");
                let reference = format!("{name}-gnu");
                let mut objects = vec![kind, "hook.o"];
                if defined {
                    objects.push("defined.o");
                }
                c.gnu(&[&objects[..], &["-o", &reference]].concat());
                let expected = if defined { "present 23\n" } else { "absent 5\n" };
                c.expect(&reference, expected);
                c.cc(&[&objects[..], &["-o", &name]].concat());
                c.expect(&name, expected);
                let kept = |image: &str| {
                    c.dynamic_relocations(image, "R_ARM_TLS").iter().any(|entry| entry == "R_ARM_TLS_DESC hook")
                };
                assert_eq!(kept(&name), !defined, "{name}");
                assert_eq!(kept(&reference), !defined, "{reference}");
            }
            let args = [kind, "hook.o", "-Wl,--no-as-needed", "-L.", "-lhook"];
            c.gnu(&[&args[..], &["-o", "imported-gnu"]].concat());
            c.cc(&[&args[..], &["-o", "imported"]].concat());
            for name in ["imported", "imported-gnu"] {
                c.expect(name, "present 23\n");
                assert!(c.dynamic_relocations(name, "R_ARM_TLS").iter().any(|r| r == "R_ARM_TLS_TPOFF32 hook"));
            }
        }
    }
}

#[test]
fn waived_arm_float_mismatches_run_and_keep_gnus_first_abi() {
    let Some(mut c) = arm() else { return };
    c.env.push(("BALD_CACHE", "0".into()));
    c.write("helper.c", "int checksum(const unsigned char *p, int n) { int s=0; while(n--) s=s*31+*p++; return s; }\n");
    c.write(
        "main.c",
        "#include <stdio.h>\nint checksum(const unsigned char *,int);\n\
         int main(void) { printf(\"%d\\n\", checksum((const unsigned char *)\"abc\",3)); }\n",
    );
    c.cc(&["-O2", "-c", "main.c", "-o", "main.o"]);
    c.cc(&["-O2", "-mfloat-abi=softfp", "-c", "helper.c", "-o", "helper.o"]);
    for order in [["main.o", "helper.o"], ["helper.o", "main.o"]] {
        for linker in [Ld::Gnu, Ld::Bald] {
            let output = c.driver("gcc", linker, &[&order[..], &["-no-pie", "-o", "refused"]].concat());
            assert!(!output.status.success(), "{linker:?} must reject the mismatch by default");
        }
        let args = [&order[..], &["-no-pie", "-Wl,--no-warn-mismatch"]].concat();
        c.gnu(&[&args[..], &["-o", "gnu"]].concat());
        c.expect("gnu", "96354\n");
        c.cc(&[&args[..], &["-o", "bald"]].concat());
        c.expect("bald", "96354\n");
        let flags = |name: &str| {
            c.readelf(&["-h"], name).lines().find(|line| line.contains("Flags:")).unwrap().trim().to_owned()
        };
        assert_eq!(flags("bald"), flags("gnu"));
    }
}

#[test]
fn textrel_warning_overrides_match_gnu_for_inferred_x86_and_non_x86_targets() {
    let t = TestDir::new();
    std::fs::write(
        t.path("table.c"),
        "static int levels[4]={1,2,3,4}; const int *const table[]={&levels[0],&levels[2]};\n",
    )
    .unwrap();
    for (compiler, reference, x86) in [
        ("gcc", "ld", true),
        ("aarch64-linux-gnu-gcc", "aarch64-linux-gnu-ld", false),
        ("riscv64-linux-gnu-gcc", "riscv64-linux-gnu-ld", false),
    ] {
        if !bald_test_support_base::elf_tools::available(compiler) {
            eprintln!("skipping {compiler}: compiler not available");
            continue;
        }
        let object = format!("{compiler}.o");
        let output = Command::new(compiler)
            .current_dir(t.dir.path())
            .args(["-O2", "-fno-pic", "-c", "table.c", "-o", &object])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        for options in [vec![], vec!["--warn-textrel"], vec!["-z", "notext"], vec!["-z", "notext", "--warn-textrel"]] {
            let expect_warning = match options.last().copied() {
                Some("--warn-textrel") => true,
                Some("--no-warn-textrel" | "notext") => false,
                _ => x86,
            };
            let reference = if x86 {
                std::env::var_os("BALD_REFERENCE_GNU_LD")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| reference.into())
            } else {
                reference.into()
            };
            for linker in [reference, bald_bfd_executable()] {
                let output = Command::new(&linker)
                    .env("BALD_CACHE", "0")
                    .current_dir(t.dir.path())
                    .args(["-shared", "--fatal-warnings", "-o", "libtable.so", &object])
                    .args(&options)
                    .output()
                    .unwrap();
                assert_eq!(
                    output.status.success(),
                    !expect_warning,
                    "{linker:?} {compiler} {options:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}
