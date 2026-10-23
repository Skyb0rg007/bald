//! lld-link driver behaviour: input `.edata`, IMAGE_SCN_LNK_INFO sections,
//! `/SECTION` and `.bss`, executable import libraries, input lookup,
//! `.drectve` bare tokens, `LINK`/`_LINK_` and `/lib`.

use bald_test_support_pe::pe::{
    P, bald, bald_as_lld_link, pe_data_directory, pe_section, readobj, run, run_err, stderr, tools,
};
use std::path::Path;

const TRIPLE: &str = "x86_64-windows-msvc";

/// A DLL object whose hand-built `.edata` exports `f` as `only`.
const EDATA: &str = "  .text
  .globl f, g, _DllMainCRTStartup
f: ret
g: ret
_DllMainCRTStartup: movl $1, %eax
  ret
  .section .edata,\"dr\"
  .long 0, 0
  .short 0, 0
  .long name@IMGREL
  .long 1, 1, 1
  .long funcs@IMGREL, names@IMGREL, ords@IMGREL
funcs: .long f@IMGREL
names: .long fname@IMGREL
ords: .short 0
name: .asciz \"e.dll\"
fname: .asciz \"only\"
";

/// An executable reading a word from an IMAGE_SCN_LNK_INFO data section.
const INFO: &str = "  .text
  .globl mainCRTStartup
mainCRTStartup:
  movl info(%rip), %eax
  ret
  .section .inf,\"dri\"
info: .long 42
";

fn exports(image: &Path) -> Vec<String> {
    (readobj(&["--coff-exports"], image).lines())
        .filter_map(|line| line.trim().strip_prefix("Name: ").map(str::to_owned))
        .collect()
}

#[test]
fn input_edata_is_the_export_table_in_both_personalities() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("e", TRIPLE, EDATA);
    let dll = t.path("lld.dll");
    let output = bald_as_lld_link(t.dir.path())
        .args(["/dll", "/noentry", "/export:g"])
        .arg(format!("/out:{}", dll.display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    // lld-link warns when an input `.edata` overrides exports.
    assert!(stderr(&output).contains("literal .edata sections override exports"));
    assert_eq!(exports(&dll), ["only"]);
    let (rva, bytes) = pe_section(&dll, b".edata");
    let (directory, size) = pe_data_directory(&dll, 0);
    assert_eq!(u64::from(directory), rva);
    assert!(size >= 0x28 && size as usize <= bytes.len(), "{size:#x}");
    // GNU ld takes the input table too, instead of auto-exporting.
    let gnu = t.path("gnu.dll");
    run(bald("_DllMainCRTStartup", &gnu)
        .arg("--shared")
        .arg(&object));
    assert_eq!(exports(&gnu), ["only"]);
}

#[test]
fn lnk_info_sections_without_lnk_remove_are_kept() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("i", TRIPLE, INFO);
    let exe = t.path("i.exe");
    run(bald_as_lld_link(t.dir.path())
        .arg("/subsystem:console")
        .arg(format!("/out:{}", exe.display()))
        .arg(&object));
    assert_eq!(pe_section(&exe, b".inf").1[..4], 42u32.to_le_bytes());
}

#[test]
fn section_shared_data_keeps_bss_attributes() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble(
        "d",
        TRIPLE,
        "  .text
  .globl _DllMainCRTStartup
_DllMainCRTStartup: movl counter(%rip), %eax
  addl initd(%rip), %eax
  ret
  .data
initd: .long 5
  .bss
counter: .long 0
",
    );
    let dll = t.path("d.dll");
    run(bald_as_lld_link(t.dir.path())
        .args(["/dll", "/noentry", "/section:.data,RWS"])
        .arg(format!("/out:{}", dll.display()))
        .arg(&object));
    let sections = readobj(&["--sections"], &dll);
    for name in [".data", ".bss"] {
        let header = sections
            .split("Section {")
            .find(|block| block.contains(&format!("Name: {name} ")))
            .unwrap_or_else(|| panic!("{name} missing:\n{sections}"));
        assert_eq!(
            header.contains("IMAGE_SCN_MEM_SHARED"),
            name == ".data",
            "{name}:\n{header}"
        );
        assert!(header.contains("IMAGE_SCN_MEM_READ"), "{name}:\n{header}");
        assert!(header.contains("IMAGE_SCN_MEM_WRITE"), "{name}:\n{header}");
    }
}

#[test]
fn executable_with_exports_gets_an_import_library() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("i", TRIPLE, INFO);
    let link = |name: &str, extra: &[&str]| {
        run(bald_as_lld_link(t.dir.path())
            .arg("/subsystem:console")
            .args(extra)
            .arg(format!("/out:{}", t.path(&format!("{name}.exe")).display()))
            .arg(&object));
        t.path(&format!("{name}.lib")).exists()
    };
    assert!(link("exported", &["/export:mainCRTStartup"]));
    assert!(!link("plain", &[]));
    assert!(!link("noimplib", &["/export:mainCRTStartup", "/noimplib"]));
}

#[test]
fn bare_input_names_are_searched_and_get_obj() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("i", TRIPLE, INFO);
    let sub = t.path("sub");
    std::fs::create_dir(&sub).unwrap();
    std::fs::copy(&object, sub.join("main.obj")).unwrap();
    std::fs::copy(&object, sub.join("other.o")).unwrap();
    for (name, input, env) in [
        ("a", "main", None),
        ("b", "other.o", None),
        ("c", "main.obj", Some("sub")),
    ] {
        let mut command = bald_as_lld_link(t.dir.path());
        command.current_dir(t.dir.path()).env_remove("LIB");
        match env {
            Some(lib) => command.env("LIB", lib),
            None => command.arg("/libpath:sub"),
        };
        run(command
            .args(["/subsystem:console", input])
            .arg(format!("/out:{name}.exe")));
        assert!(t.path(&format!("{name}.exe")).exists());
    }
    let error = run_err(
        bald_as_lld_link(t.dir.path())
            .current_dir(t.dir.path())
            .args([
                "/subsystem:console",
                "/libpath:sub",
                "nothere",
                "/out:d.exe",
            ]),
    );
    assert!(error.contains("nothere"), "{error}");
}

#[test]
fn bare_drectve_tokens_are_refused() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble(
        "bare",
        TRIPLE,
        "  .section .drectve,\"yn\"
  .ascii \"foo.lib /EXPORT:bar\"
  .text
  .globl bar
bar: ret
",
    );
    let error = run_err(
        bald_as_lld_link(t.dir.path())
            .args(["/dll", "/noentry"])
            .arg(format!("/out:{}", t.path("bare.dll").display()))
            .arg(&object),
    );
    assert!(
        error.contains("foo.lib is not allowed in .drectve"),
        "{error}"
    );
}

#[test]
fn link_environment_variables_surround_the_command_line() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("i", TRIPLE, INFO);
    let exe = t.path("i.exe");
    let command = || {
        let mut command = bald_as_lld_link(t.dir.path());
        command
            .env_remove("LINK")
            .env_remove("_LINK_")
            .arg("/entry:mainCRTStartup")
            .arg(format!("/out:{}", exe.display()))
            .arg(&object);
        command
    };
    // `LINK` comes first, so the command line's /ENTRY wins.
    run(command().env("LINK", "/entry:nothere \"/subsystem:console\""));
    let error = run_err(command().env("_LINK_", "/entry:nothere /subsystem:console"));
    assert!(error.contains("nothere"), "{error}");
}

#[test]
fn librarian_mode_is_refused_clearly() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("i", TRIPLE, INFO);
    // `/lib` must come first, before the helper's `--no-fork`.
    bald_as_lld_link(t.dir.path());
    let link = t.path(&format!("lld-link{}", std::env::consts::EXE_SUFFIX));
    let error = run_err(
        std::process::Command::new(link)
            .arg("/LIB")
            .arg(&object)
            .arg(format!("/out:{}", t.path("i.lib").display())),
    );
    assert!(
        error.contains("librarian mode) is not supported"),
        "{error}"
    );
}
