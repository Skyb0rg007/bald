//! Versioned COPY definitions must survive replacement binding proofs.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_elf::elf_harness::driver;
use std::path::{Path, PathBuf};
use std::process::Command;

const FLAGS: &[&str] = &[
    "-O0",
    "-fPIE",
    "-ffunction-sections",
    "-fdata-sections",
    "-fasynchronous-unwind-tables",
];

fn link(t: &TestDir, inputs: &[PathBuf], cold: bool) -> String {
    let mut command = driver(t, "cc");
    command
        .args([
            "-pie",
            "-Wl,--incremental,--no-fork,--gc-sections,--stats",
            "-o",
        ])
        .arg(t.path(if cold { "fresh" } else { "out" }))
        .args(inputs)
        .env(
            "BALD_CACHE",
            if cold { "0".into() } else { t.path("cache") },
        );
    String::from_utf8_lossy(&output_ok(&mut command, "COPY relink").stderr).into_owned()
}

fn run(image: &Path) -> Vec<u8> {
    output_ok(
        Command::new(image).env("LD_LIBRARY_PATH", image.parent().unwrap()),
        "COPY executable",
    )
    .stdout
}

#[test]
fn versioned_stderr_copy_is_reused_for_structural_edits() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", "#include <stdio.h>\nint value(int); int main(void) { printf(\"%d\\n\", value(2)); return 0; }", FLAGS);
    let old = "#include <stdio.h>\nint spare(void) { return 7; } int value(int x) { return x + (stderr != 0); }";
    let value = t.obj("value.c", old, FLAGS);
    let inputs = [main, value];
    link(&t, &inputs, false);
    let relocations = output_ok(
        Command::new("readelf").args(["-rW"]).arg(t.path("out")),
        "COPY relocations",
    );
    assert!(
        String::from_utf8_lossy(&relocations.stdout)
            .lines()
            .any(|l| l.contains("R_X86_64_COPY") && l.contains("stderr@"))
    );
    for body in [
        "volatile int y = x; return y + 5 + (stderr != 0);",
        "volatile int y = x; return y + 8 + (stderr != 0);",
    ] {
        t.obj(
            "value.c",
            &format!("#include <stdio.h>\nint value(int x) {{ {body} }}"),
            FLAGS,
        );
        let log = link(&t, &inputs, false);
        assert!(log.contains("replace-link"), "{log}");
        link(&t, &inputs, true);
        assert_eq!(run(&t.path("out")), run(&t.path("fresh")));
        assert!(link(&t, &inputs, false).contains("null-link"));
    }
}

#[test]
fn removing_the_last_copy_reference_requires_a_full_link() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", "#include <stdio.h>\nint value(void); int main(void) { printf(\"%d\\n\", value()); return 0; }", FLAGS);
    let value = t.obj(
        "value.c",
        "#include <stdio.h>\nint spare(void) { return 7; } int value(void) { return stderr != 0; }",
        FLAGS,
    );
    let inputs = [main, value];
    link(&t, &inputs, false);
    t.obj(
        "value.c",
        "int value(void) { volatile int n = 9; return n + 1; }",
        FLAGS,
    );
    let log = link(&t, &inputs, false);
    assert!(
        log.contains("stderr loses its last import reference"),
        "{log}"
    );
    assert!(!log.contains("replace-link"), "{log}");
    link(&t, &inputs, true);
    assert_eq!(run(&t.path("out")), run(&t.path("fresh")));
}

#[test]
fn changed_default_version_of_copied_data_requires_a_full_link() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    std::fs::write(t.path("versions.map"), "V1 {}; V2 {} V1;").unwrap();
    let library = t.path("libcopy.so");
    let directory = t.path("");
    let build = |version| {
        let source = format!(
            "int one = 11; int two = 29;\n__asm__(\".symver one,datum{}V1\");\n__asm__(\".symver two,datum{}V2\");\n",
            if version == 1 { "@@" } else { "@" },
            if version == 2 { "@@" } else { "@" }
        );
        std::fs::write(directory.join("versions.c"), source).unwrap();
        output_ok(
            Command::new("cc")
                .args(["-shared", "-fPIC", "-Wl,-soname,libcopy.so"])
                .arg(format!(
                    "-Wl,--version-script={}",
                    directory.join("versions.map").display()
                ))
                .arg(directory.join("versions.c"))
                .arg("-o")
                .arg(&library),
            "versioned data DSO",
        );
    };
    build(1);
    let main = t.obj("main.c", "#include <stdio.h>\nint value(void); int main(void) { printf(\"%d\\n\", value()); return 0; }", FLAGS);
    let value = t.obj(
        "value.c",
        "extern int datum; int spare(void) { return 1; } int value(void) { return datum; }",
        FLAGS,
    );
    let inputs = [main, value, library.clone()];
    link(&t, &inputs, false);
    assert_eq!(run(&t.path("out")), b"11\n");
    build(2);
    t.obj(
        "value.c",
        "extern int datum; int value(void) { volatile int n = datum; return n; }",
        FLAGS,
    );
    let log = link(&t, &inputs, false);
    assert!(
        !log.contains("replace-link") && !log.contains("patch-link"),
        "{log}"
    );
    link(&t, &inputs, true);
    assert_eq!(run(&t.path("out")), b"29\n");
    assert_eq!(run(&t.path("out")), run(&t.path("fresh")));
}
