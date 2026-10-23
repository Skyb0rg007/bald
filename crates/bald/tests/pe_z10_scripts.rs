//! GNU PE implicit scripts retain file order, search paths and diagnostics.
use bald_test_support_pe::pe::{P, bald, bald_as_lld_link, pe_section, run, run_err, tools};

#[test]
fn gnu_pe_expands_nested_input_and_group_scripts_and_library_wrappers() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = t.assemble(
        "entry",
        "x86_64-windows-gnu",
        ".text\n.globl entry\nentry: jmp answer\n",
    );
    let definition = t.assemble(
        "answer",
        "x86_64-windows-gnu",
        ".text\n.globl answer\nanswer: ret\n.data\n.long 42\n",
    );
    t.llvm_ar("libanswer.a", &[&definition]);
    std::fs::write(t.path("inner.ld"), "INPUT(-lanswer)\n").unwrap();
    std::fs::write(
        t.path("libwrapped.a"),
        "OUTPUT_FORMAT(pei-x86-64)\nGROUP ( inner.ld )\n",
    )
    .unwrap();
    for library in [false, true] {
        let exe = t.path("script.exe");
        let mut command = bald("entry", &exe);
        command
            .current_dir(t.dir.path())
            .arg("-L")
            .arg(t.dir.path())
            .arg(&entry);
        if library {
            command.arg("-lwrapped");
        } else {
            command.arg(t.path("libwrapped.a"));
        }
        run(&mut command);
        assert_eq!(pe_section(&exe, b".data").1[..4], 42u32.to_le_bytes());
    }
    std::fs::write(
        t.path("search.ld"),
        format!(
            "SEARCH_DIR(\"{}\")\nINCLUDE inner.ld\n",
            t.dir.path().to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    run(bald("entry", &t.path("search.exe"))
        .current_dir(t.dir.path())
        .arg(&entry)
        .arg(t.path("search.ld")));
}

#[test]
fn implicit_script_errors_and_recursive_inputs_are_reported() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = t.assemble(
        "entry",
        "x86_64-windows-gnu",
        ".text\n.globl entry\nentry: ret\n",
    );
    for (source, expected) in [
        ("INPUT ( missing.o )", "cannot find missing.o"),
        ("GROUP (", "invalid linker script"),
        ("INPUT ( script.ld )", "recursive linker script"),
    ] {
        std::fs::write(t.path("script.ld"), source).unwrap();
        let error = run_err(
            bald("entry", &t.path("bad.exe"))
                .current_dir(t.dir.path())
                .arg(&entry)
                .arg(t.path("script.ld")),
        );
        assert!(error.contains(expected), "{error}");
    }
    std::fs::write(t.path("script.ld"), "INPUT ( entry.obj )").unwrap();
    let error = run_err(
        bald_as_lld_link(t.dir.path())
            .args(["/entry:entry", "/subsystem:console"])
            .arg(format!("/out:{}", t.path("bad-lld.exe").display()))
            .arg(&entry)
            .arg(t.path("script.ld")),
    );
    assert!(
        error.contains("neither a supported COFF object nor an archive"),
        "{error}"
    );
}
