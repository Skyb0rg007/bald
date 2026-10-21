use super::*;

fn link_textrel_library(t: &mut TestDir, extra: &[&str]) -> (PathBuf, Output) {
    // The large code model without -fPIC puts an absolute address in .text.
    let object = t.obj(
        "textrel.c",
        "static int value = 3; int *get_value(void) { return &value; }",
        &["-fno-pic", "-mcmodel=large"],
    );
    let library = t.path("libtextrel.so");
    let output = Command::new(bald_executable())
        .args(["-shared", "-o"])
        .arg(&library)
        .arg(object)
        .args(extra)
        .output()
        .unwrap();
    (library, output)
}

#[test]
fn z_notext_text_relocations_mark_the_output_and_load() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let (library, result) = link_textrel_library(&mut t, &["-z", "notext"]);
    assert_success(&result);
    let dynamic = readelf_stdout(&["-dW"], &library);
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
    output_ok(
        Command::new("cc")
            .arg("-o")
            .arg(&program)
            .arg(&main)
            .arg(&library)
            .arg(format!("-Wl,-rpath,{}", t.path("").display())),
        "cc",
    );
    assert_eq!(run(&program).status.code(), Some(3));
}

#[test]
fn text_relocations_are_refused_unless_z_notext_is_last() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    // GNU permits text relocations by default; explicit -z text rejects them.
    let (library, result) = link_textrel_library(&mut t, &[]);
    assert_success(&result);
    assert!(readelf_stdout(&["-dW"], &library).contains("(TEXTREL)"));
    for extra in [&["-z", "text"][..], &["-z", "notext", "-z", "text"]] {
        let (_, result) = link_textrel_library(&mut t, extra);
        assert!(!result.status.success(), "{extra:?}");
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            error.contains("(.text+")
                && error.contains(
                    "relocation R_X86_64_64 cannot be used against local symbol in read-only section; recompile with -fPIC, or pass -z notext"
                ),
            "{extra:?}: {error}"
        );
    }

    let (_, result) = link_textrel_library(&mut t, &["-z", "text", "-z", "notext"]);
    assert_success(&result);

    let (_, result) = link_textrel_library(&mut t, &["-z", "notext", "--warn-textrel"]);
    let warning = assert_success(&result);
    assert!(warning.contains("DT_TEXTREL"), "{warning}");
}

#[test]
fn gnu_non_pic_pie_allows_textrel_unless_z_text() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    // movabs $value: an R_X86_64_64 in .text against a global.
    let get = t.obj(
        "get.c",
        "int value = 7; int *get(void) { return &value; }",
        &["-fno-pic", "-mcmodel=large"],
    );
    let main = t.obj(
        "main.c",
        "int *get(void); int main(void) { return *get(); }",
        &["-fPIE"],
    );
    let link = |extra: &[&str]| {
        let program = t.path("main");
        let output = with_bald("cc", &t)
            .args(["-pie", "-o"])
            .arg(&program)
            .arg(&main)
            .arg(&get)
            .args(extra)
            .output()
            .unwrap();
        (program, output)
    };
    let (program, result) = link(&[]);
    assert_success(&result);
    assert!(readelf_stdout(&["-dW"], &program).contains("(TEXTREL)"));
    assert_eq!(run(&program).status.code(), Some(7));
    let (_, result) = link(&["-Wl,-z,text"]);
    assert!(!result.status.success());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        error.contains(
            "relocation R_X86_64_64 cannot be used against symbol `value' in read-only section"
        ),
        "{error}"
    );

    let (program, result) = link(&["-Wl,-z,notext"]);
    assert_success(&result);
    let dynamic = readelf_stdout(&["-dW"], &program);
    assert!(dynamic.contains("(TEXTREL)"), "{dynamic}");
    assert_eq!(run(&program).status.code(), Some(7));
}
