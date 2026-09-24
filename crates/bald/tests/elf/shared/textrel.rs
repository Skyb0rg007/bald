use super::*;

fn link_textrel_library(t: &mut TestDir, extra: &[&str]) -> (PathBuf, Output) {
    // The large code model without -fPIC puts an absolute address in .text.
    let object = t.obj(
        "textrel.c",
        "static int value = 3; int *get_value(void) { return &value; }",
        &["-fno-pic", "-mcmodel=large"],
    );
    let library = t.path("libtextrel.so");
    let output = Command::new(bald_test_support_base::bald_executable())
        .args(["-shared", "-o"])
        .arg(&library)
        .arg(object)
        .args(extra)
        .output()
        .unwrap();
    (library, output)
}

#[test]
fn text_relocations_mark_the_output_and_load() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let (library, result) = link_textrel_library(&mut t, &[]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let dynamic = Command::new(readelf())
        .arg("-dW")
        .arg(&library)
        .output()
        .unwrap();
    let dynamic = String::from_utf8_lossy(&dynamic.stdout);
    assert!(dynamic.contains("(TEXTREL)"), "{dynamic}");
    assert!(
        dynamic.contains("FLAGS") && dynamic.contains("TEXTREL"),
        "{dynamic}"
    );

    // Without DT_TEXTREL the loader faults writing the read-only page.
    let main = t.path("main.c");
    std::fs::write(
        &main,
        "int *get_value(void); int main(void) { return *get_value(); }",
    )
    .unwrap();
    let program = t.path("main");
    let status = Command::new("cc")
        .arg("-o")
        .arg(&program)
        .arg(&main)
        .arg(&library)
        .arg(format!("-Wl,-rpath,{}", t.path("").display()))
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(run(&program).status.code(), Some(3));
}

#[test]
fn z_text_rejects_text_relocations_and_warn_textrel_reports_them() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let (_, result) = link_textrel_library(&mut t, &["-z", "text"]);
    assert!(!result.status.success());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        error.contains("read-only section") && error.contains(".text+"),
        "{error}"
    );

    let (_, result) = link_textrel_library(&mut t, &["-z", "text", "-z", "notext"]);
    assert!(result.status.success());

    let (_, result) = link_textrel_library(&mut t, &["--warn-textrel"]);
    assert!(result.status.success());
    let warning = String::from_utf8_lossy(&result.stderr);
    assert!(warning.contains("DT_TEXTREL"), "{warning}");
}
