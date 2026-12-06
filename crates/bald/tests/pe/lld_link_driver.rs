use bald_test_support_pe::pe::{
    P, bald, bald_as_lld_link, lld_link, pe_data_directory, pe_has_section, pe_section, readobj, run, run_err, stderr,
    tools,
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

/// An ordinary executable used by the driver-option tests.
const INFO: &str = "  .text
  .globl mainCRTStartup
mainCRTStartup:
  movl info(%rip), %eax
  ret
  .section .inf,\"dr\"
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
    let reference = t.path("reference.dll");
    run(lld_link("_DllMainCRTStartup", &reference).args(["/dll", "/noentry", "/export:g"]).arg(&object));
    for image in [&dll, &reference] {
        assert_eq!(exports(image), ["only"]);
        assert!(!pe_has_section(image, b".edata"));
        let (rva, bytes) = pe_section(image, b".rdata");
        let (directory, size) = pe_data_directory(image, 0);
        assert!(u64::from(directory) >= rva && size >= 0x28);
        assert!(u64::from(directory) - rva + u64::from(size) <= bytes.len() as u64);
    }
    // GNU ld takes the input table too, instead of auto-exporting.
    let gnu = t.path("gnu.dll");
    run(bald("_DllMainCRTStartup", &gnu).arg("--shared").arg(&object));
    assert_eq!(exports(&gnu), ["only"]);
}

#[test]
fn lnk_info_sections_are_discarded_in_lld_personalities() {
    if !tools() {
        return;
    }
    let t = P::new();
    let source = INFO.replace("\"dr\"", "\"dri\"");
    let object = t.assemble("i", TRIPLE, &source);
    let exe = t.path("i.exe");
    let error = run_err(
        bald_as_lld_link(t.dir.path()).arg("/subsystem:console").arg(format!("/out:{}", exe.display())).arg(&object),
    );
    assert!(error.contains("discarded"), "{error}");
    let source = source.replace("movl info(%rip), %eax", "movl $42, %eax");
    let object = t.assemble("unused", TRIPLE, &source);
    run(bald_as_lld_link(t.dir.path()).arg("/subsystem:console").arg(format!("/out:{}", exe.display())).arg(&object));
    assert!(!pe_has_section(&exe, b".inf"));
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
    let reference = t.path("reference.dll");
    run(lld_link("_DllMainCRTStartup", &reference).args(["/dll", "/noentry", "/section:.data,RWS"]).arg(&object));
    for image in [&dll, &reference] {
        let sections = readobj(&["--sections"], image);
        for name in [".data", ".bss"] {
            let header = sections.split("Section {").find(|block| block.contains(&format!("Name: {name} "))).unwrap();
            assert_eq!(header.contains("IMAGE_SCN_MEM_SHARED"), name == ".data", "{}: {header}", image.display());
            assert!(header.contains("IMAGE_SCN_MEM_READ"), "{header}");
            assert!(header.contains("IMAGE_SCN_MEM_WRITE"), "{header}");
        }
        assert_eq!(&pe_section(image, b".data").1[..4], &[5, 0, 0, 0]);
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
    for (name, input, env) in [("a", "main", None), ("b", "other.o", None), ("c", "main.obj", Some("sub"))] {
        let mut command = bald_as_lld_link(t.dir.path());
        command.current_dir(t.dir.path()).env_remove("LIB");
        match env {
            Some(lib) => command.env("LIB", lib),
            None => command.arg("/libpath:sub"),
        };
        run(command.args(["/subsystem:console", input]).arg(format!("/out:{name}.exe")));
        assert!(t.path(&format!("{name}.exe")).exists());
    }
    let error = run_err(bald_as_lld_link(t.dir.path()).current_dir(t.dir.path()).args([
        "/subsystem:console",
        "/libpath:sub",
        "nothere",
        "/out:d.exe",
    ]));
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
    assert!(error.contains("foo.lib is not allowed in .drectve"), "{error}");
}

#[test]
fn link_environment_variables_precede_the_command_line() {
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
    // Both environment variables precede explicit arguments, as in LLD.
    run(command().env("LINK", "/entry:nothere \"/subsystem:console\""));
    run(command().env("_LINK_", "/entry:nothere /subsystem:console"));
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
        std::process::Command::new(link).arg("/LIB").arg(&object).arg(format!("/out:{}", t.path("i.lib").display())),
    );
    assert!(error.contains("librarian mode) is not supported"), "{error}");
}

/// `/INFERASANLIBS` (as `cl /fsanitize=address` objects ask) adds the
/// AddressSanitizer runtime for the CRT in use: its import library, and all of
/// that CRT's thunk library, whose registration nothing references.
#[test]
fn infer_asan_libs_adds_the_runtime_for_the_crt() {
    if !tools() {
        return;
    }
    let t = P::new();
    let library = |name: &str, src: &str| {
        let object = t.cc(&format!("{name}.c"), src);
        t.llvm_lib(&format!("{name}.lib"), &[&object])
    };
    // Each CRT names a library that defines the allocator the static thunk
    // replaces, as libcmt names libucrt: the thunk must load before it.
    library("ucrt", "int crt_free(void){ return 1; }\n");
    for crt in ["msvcrt", "libcmt"] {
        library(crt, &format!("#pragma comment(lib, \"ucrt\")\nint {crt}_marker = 1;\n"));
    }
    library("clang_rt.asan_dynamic-x86_64", "int asan_runtime(void){ return 3; }\n");
    for (thunk, free) in [("dynamic", ""), ("static", "int crt_free(void){ return 2; }\n")] {
        let src = format!("__attribute__((section(\".{thunk}\"), used)) static int registered = 7;\n{free}");
        library(&format!("clang_rt.asan_{thunk}_runtime_thunk-x86_64"), &src);
    }
    let main = |crt: &str| {
        let src = format!(
            "#pragma comment(lib, \"{crt}\")\n#pragma comment(linker, \"/InferAsanLibs\")\n\
             extern int {crt}_marker;\nint asan_runtime(void);\nint crt_free(void);\n\
             int entry(void){{ return asan_runtime() + {crt}_marker + crt_free(); }}\n"
        );
        t.cc(&format!("main-{crt}.c"), &src)
    };
    let link = |object: &Path, extra: &[&str]| {
        let mut command = bald_as_lld_link(t.dir.path());
        command.args(["/entry:entry", "/subsystem:console"]).arg(format!("/libpath:{}", t.dir.path().display()));
        command.args(extra).arg(format!("/out:{}", t.path("asan.exe").display())).arg(object);
        command
    };
    for (crt, thunk, other) in [("msvcrt", ".dynamic", ".static"), ("libcmt", ".static", ".dynamic")] {
        run(&mut link(&main(crt), &[]));
        let image = t.path("asan.exe");
        assert!(pe_has_section(&image, thunk.as_bytes()) && !pe_has_section(&image, other.as_bytes()), "{crt}");
        // The command line can turn the inference off.
        let error = run_err(&mut link(&main(crt), &["/inferasanlibs:no"]));
        assert!(error.contains("asan_runtime"), "{error}");
    }
}

/// link.exe forms lld-link leaves out, for Bald under its own name: `/NOD`
/// for `/NODEFAULTLIB`, an extensionless `/DEFAULTLIB` naming an explicitly
/// supplied library, and a `.idata$2` section that holds no import descriptors.
#[test]
fn link_exe_spellings_and_non_descriptor_idata() {
    if !tools() {
        return;
    }
    let t = P::new();
    let main = t.assemble(
        "main.obj",
        TRIPLE,
        ".text\n.globl entry\nentry: call provided\nret\n.section .idata$2,\"dr\"\n.long 1\n\
         .section .drectve,\"yn\"\n.ascii \" /defaultlib:missing\"\n",
    );
    std::fs::create_dir(t.path("sdk libs")).unwrap();
    let provider = t.assemble("provider.obj", TRIPLE, ".text\n.globl provided\nprovided: ret\n");
    let library = t.llvm_lib("sdk libs/provider.lib", &[&provider]);
    let link = |extra: &[&str]| {
        let mut command = std::process::Command::new(bald_test_support_base::bald_executable());
        command.args(["--no-fork", "/entry:entry", "/subsystem:console"]).args(extra);
        command.arg(format!("/out:{}", t.path("a.exe").display())).arg(&main).arg(&library);
        command
    };
    // Without /NOD, the directive's missing library stops the link.
    assert!(run_err(&mut link(&[])).contains("missing"));
    run(&mut link(&["/nod", "/defaultlib:provider"]));
    run(&mut link(&["/NOD:missing.lib", "/defaultlib:PROVIDER"]));
}

/// link.exe takes the later of `/ENTRY` and `/NOENTRY`; lld-link always
/// takes `/NOENTRY`.
#[test]
fn the_later_of_entry_and_noentry_wins_under_bald_s_own_name() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("dll.obj", TRIPLE, ".text\nret\n.globl custom\ncustom: ret\n");
    let image = t.path("a.dll");
    let entry = |native: bool, options: &[&str]| {
        let mut command = if native {
            let mut command = std::process::Command::new(bald_test_support_base::bald_executable());
            command.arg("--no-fork");
            command
        } else {
            bald_as_lld_link(t.dir.path())
        };
        run(command
            .args(["/dll", "/nodefaultlib"])
            .args(options)
            .arg(format!("/out:{}", image.display()))
            .arg(&object));
        let headers = readobj(&["--file-headers"], &image);
        headers.lines().find(|line| line.contains("AddressOfEntryPoint")).unwrap().ends_with(" 0x0")
    };
    assert!(!entry(true, &["/noentry", "/entry:custom"]));
    for (native, options) in [(true, ["/entry:custom", "/noentry"]), (false, ["/noentry", "/entry:custom"])] {
        assert!(entry(native, &options), "{options:?}");
    }
}
