use super::*;
use bald_test_support_base::elf_libc::bald_as_ld;
use std::process::Command;

#[test]
fn gnu_positional_sections_preserve_defaults_with_defsyms() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile(
        "a.s",
        ".globl _start\n_start: ret\n.data\n.quad __ehdr_start\n.section .tag,\"aw\"\n.quad 7\n",
        &[],
    );
    for section in [".mine", ".data", ".rodata", ".init_array"] {
        let script = write_file(
            &t,
            "p.ld",
            &format!("SECTIONS {{ {section} : {{ *(.tag) }} }} chosen = DEFINED(option) ? 3 : 1;"),
        );
        for before in [false, true] {
            let image = t.path("image");
            let mut cmd = Command::new(bald_as_ld(&t).join("ld"));
            cmd.arg(&obj);
            if before {
                cmd.arg("--defsym=option=3");
            }
            cmd.arg(&script);
            if !before {
                cmd.arg("--defsym=option=3");
            }
            assert_success(&cmd.arg("-o").arg(&image).output().unwrap());
            assert_eq!(sym(&image, "chosen"), 3);
            assert_eq!(sym(&image, "__ehdr_start"), 0x400000);
            if section == ".data" {
                let sections = readelf_ok(&["-SW"], &image);
                assert_eq!(
                    sections
                        .lines()
                        .filter(|l| l.split_whitespace().any(|w| w == ".data"))
                        .count(),
                    2
                );
            }
        }
    }
}

#[test]
fn gnu_provide_observes_statement_and_input_order() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile("a.s", ".globl _start\n_start: ret\n.data\n.quad q\n", &[]);
    let script = write_file(
        &t,
        "s.ld",
        "SECTIONS { . = 0x400000; .text : { *(.text) } PROVIDE(q = 16); observed = DEFINED(q); x = q; q = 5; PROVIDE(p = 16); y = p; PROVIDE(p = 32); .data : { *(.data) QUAD(p) } .tab : { tab_start = .; PROVIDE(r = 1); QUAD(r) PROVIDE(r = 2); } }",
    );
    for before in [false, true] {
        let image = t.path("image");
        let mut cmd = Command::new(bald_as_ld(&t).join("ld"));
        if before {
            cmd.arg(&obj);
        }
        cmd.arg("-T").arg(&script);
        if !before {
            cmd.arg(&obj);
        }
        assert_success(&cmd.arg("-o").arg(&image).output().unwrap());
        assert_eq!(sym(&image, "x"), if before { 16 } else { 5 });
        assert_eq!(sym(&image, "observed"), u64::from(before));
        assert_eq!((sym(&image, "p"), sym(&image, "y")), (32, 32));
        assert_eq!(sym(&image, "r"), sym(&image, "tab_start") + 2);
    }
}

#[test]
fn gnu_appended_default_names_preserve_runtime_data_and_constructors() {
    if !x86_64_host() { return; }
    let mut t = TestDir::new();
    let obj = t.compile("runtime.c", "extern char _end[], _edata[]; long data = 11; __attribute__((section(\".tag\"),used)) long tag = 7; int constructed; __attribute__((constructor)) static void init(void) { constructed = 1; } int main(void) { return data != 11 || tag != 7 || !constructed || _edata > _end; }", &[]);
    for section in [".data", ".rodata", ".init_array"] {
        let script = write_file(&t, "runtime.ld", &format!("SECTIONS {{ {section} : {{ *(.tag) }} }}"));
        for mode in ["-no-pie", "-pie"] {
            let image = t.path("runtime");
            assert_success(&driver(&t, "gcc").arg(mode).arg(&obj).arg(&script).arg("-o").arg(&image).output().unwrap());
            assert_success(&Command::new(image).output().unwrap());
        }
    }
}

#[test]
fn gnu_positional_script_loads_headers_without_readonly_inputs() {
    if !x86_64_host() { return; }
    let mut t = TestDir::new();
    let obj = t.compile("headers.s", ".globl _start\n_start: ret\n.data\n.quad __ehdr_start\n.section .tag,\"aw\"\n.quad 7\n", &[]);
    let script = write_file(&t, "headers.ld", "SECTIONS { .mine : { *(.tag) } }");
    let image = t.path("headers");
    assert_success(&Command::new(bald_as_ld(&t).join("ld")).arg(obj).arg(script).arg("-o").arg(&image).output().unwrap());
    assert_eq!(sym(&image, "__ehdr_start"), 0x400000);
}
