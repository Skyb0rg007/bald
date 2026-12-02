#![cfg(target_os = "linux")]
use bald_test_support_base::{
    bald_bfd_executable,
    elf_core::{TestDir, output_ok},
};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::{path::Path, process::Command};

fn order(t: &TestDir, linker: &Path, name: &str, script: &str) -> Vec<String> {
    std::fs::write(t.path("script"), script).unwrap();
    output_ok(
        Command::new(linker).current_dir(t.dir.path()).env("BALD_CACHE", "0").args([
            "-T",
            "script",
            "--symbol-ordering-file=order",
            "-e",
            "ta",
            "ab.o",
            "c.o",
            "-o",
            name,
        ]),
        "link ordered script",
    );
    let nm = output_ok(Command::new("nm").current_dir(t.dir.path()).args(["-n", name]), "symbols");
    String::from_utf8_lossy(&nm.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().nth(2))
        .filter(|name| ["ta", "tb", "tc"].contains(name))
        .map(str::to_owned)
        .collect()
}

#[test]
fn synthetic_inputs_do_not_split_a_description_but_script_commands_and_descriptions_do() {
    let t = TestDir::new();
    for (stem, code) in [("ab", "int tb(void){return 2;} int ta(void){return 1;}"), ("c", "int tc(void){return 3;}")] {
        std::fs::write(t.path(&format!("{stem}.c")), code).unwrap();
        output_ok(
            Command::new("clang").current_dir(t.dir.path()).args([
                "-O2",
                "-ffunction-sections",
                "-fno-asynchronous-unwind-tables",
                "-c",
                &format!("{stem}.c"),
                "-o",
                &format!("{stem}.o"),
            ]),
            "compile",
        );
    }
    std::fs::write(t.path("order"), "tc\ntb\n").unwrap();
    let ld = t.path("ld.lld");
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &ld).unwrap();
    let scripts = [
        ("SECTIONS { . = 0x10000; .text : { *(.text.*) } }", ["tc", "tb", "ta"]),
        ("SECTIONS { . = 0x10000; .text : { *(SORT_BY_NAME(.text.*)) } }", ["tc", "tb", "ta"]),
        (
            "SECTIONS { . = 0x10000; .text : { *(.text.tb) boundary = .; LONG(0x12345678) *(.text.*) } }",
            ["tb", "tc", "ta"],
        ),
        ("SECTIONS { . = 0x10000; .text : { *(.text.tb) *(.text.*) } }", ["tb", "tc", "ta"]),
    ];
    for (script, expected) in scripts {
        let reference = order(&t, &reference_lld_path(Flavor::LdLld), "ref", script);
        assert_eq!(reference, expected, "reference: {script}");
        assert_eq!(order(&t, &ld, "out", script), reference, "{script}");
    }
}
