#![cfg(target_os = "linux")]

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, pe_command, pe_section_bytes, run, tools};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A tiny CRT: runs the `.CRT$XCU` initializers, then exits with `pmain()`.
/// It also defines `type_info`'s vftable, which MSVC RTTI descriptors name.
const RUNTIME: &str = r#"
#pragma section(".CRT$XCA",read)
#pragma section(".CRT$XCZ",read)
typedef void (*fp)(void);
__declspec(allocate(".CRT$XCA")) fp xc_a[1] = {0};
__declspec(allocate(".CRT$XCZ")) fp xc_z[1] = {0};
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
const void *type_info_vftable[1] __asm__("??_7type_info@@6B@") = {0};
int pmain(void);
void mainCRTStartup(void){char*volatile a=(char*)(xc_a+1);char*volatile z=(char*)xc_z;for(;a<z;a+=sizeof(fp)){fp f=*(fp*)a;if(f)f();}ExitProcess(pmain());}
"#;

/// Compile `source` (C, or C++ when `name` ends in `.cpp`) for
/// `x86_64-pc-windows-msvc` into `<stem>.obj` with `flags`.
fn msvc_cc(t: &P, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    let compiler = if name.ends_with(".cpp") { "clang++" } else { "clang" };
    run(Command::new(compiler)
        .args(["--target=x86_64-pc-windows-msvc", "-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

fn link_both(t: &P, tag: &str, inputs: &[&Path]) -> [(std::process::Output, PathBuf); 2] {
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let image = t.path(&format!("{tag}.{who}.exe"));
        let output = command
            .current_dir(t.dir.path())
            .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", image.display()))
            .args(inputs)
            .output()
            .unwrap();
        (output, image)
    })
}

/// Exit status of `image` under Wine (or natively), if a runner exists.
fn exit_code(image: &Path) -> Option<i32> {
    pe_command(image).map(|mut command| command.output().unwrap().status.code().unwrap_or(-1))
}

/// clang puts the variable in an ANY COMDAT and its initializer pointer in a
/// `.CRT$XCU` section associative to it. When the native copy comes first it
/// prevails, and lld-link keeps its associative `.CRT$XCU` contribution alive
/// with the variable under `/OPT:REF` (the default without `/DEBUG`), so the
/// initializer runs and the program exits 42.
#[test]
fn lld_native_inline_variable_initializer_survives_opt_ref_next_to_its_bitcode_copy() {
    if !tools() || !super_tools() {
        eprintln!("skipping: clang, clang++ or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let runtime = msvc_cc(&t, "rt.c", RUNTIME, &[]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let header = "int next_value();\ninline int shared_value = next_value();\n";
    let native = msvc_cc(
        &t,
        "a.cpp",
        &format!(
            "{header}static int calls;\nint next_value() {{ return 40 + ++calls; }}\nint other();\n\
             extern \"C\" int pmain() {{ return shared_value + other(); }}\n"
        ),
        &["-std=c++17"],
    );
    for mode in ["-flto", "-flto=thin"] {
        let bitcode = msvc_cc(
            &t,
            "b.cpp",
            &format!("{header}int other() {{ return shared_value - 40; }}\n"),
            &["-std=c++17", mode],
        );
        let [(reference, expected), (bald, actual)] =
            link_both(&t, mode.trim_start_matches('-'), &[&runtime, &native, &bitcode, &kernel32]);
        assert!(reference.status.success(), "reference: {}", String::from_utf8_lossy(&reference.stderr));
        assert!(bald.status.success(), "bald {mode}: {}", String::from_utf8_lossy(&bald.stderr));
        let initializers = |image: &Path| {
            pe_section_bytes(image, b".CRT").as_chunks::<8>().0.iter().filter(|chunk| **chunk != [0; 8]).count()
        };
        assert_eq!(initializers(&expected), 1, "reference keeps one initializer pointer");
        assert_eq!(
            initializers(&actual),
            initializers(&expected),
            "{mode}: the prevailing native copy's associative .CRT$XCU initializer is kept"
        );
        if let Some(code) = exit_code(&expected) {
            assert_eq!(code, 42, "reference run");
            assert_eq!(exit_code(&actual), Some(42), "{mode}: shared_value is initialized before pmain");
        }
    }
}

/// Whether clang++ and llvm-dlltool can be launched.
fn super_tools() -> bool {
    ["clang++", "llvm-dlltool"].iter().all(|tool| Command::new(tool).arg("--version").output().is_ok())
}

/// With RTTI, clang emits the vftable `??_7Shape@@6B@` as an alias at offset 8
/// of a private array `{ complete-object-locator, slots... }` in a LARGEST
/// COMDAT, in bitcode and in the native object alike. lld-link treats the
/// bitcode copy as another member of the same COMDAT group and keeps one copy,
/// so the link succeeds (and the program exits 42).
#[test]
fn lld_bitcode_rtti_vftable_alias_and_native_copy_share_one_comdat() {
    if !tools() || !super_tools() {
        eprintln!("skipping: clang, clang++ or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let runtime = msvc_cc(&t, "rt.c", RUNTIME, &[]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let header = "struct Shape { virtual int sides() { return 4; } virtual int scale() { return 10; } };\n";
    let user = format!(
        "{header}Shape *make_shape();\nextern \"C\" int pmain() {{ Shape local; return local.sides() * make_shape()->scale() + 2; }}\n"
    );
    let maker = format!("{header}Shape *make_shape() {{ static Shape s; return &s; }}\n");
    for mode in ["-flto", "-flto=thin"] {
        let label = mode.trim_start_matches('-');
        let native = msvc_cc(&t, "c.cpp", &user, &[]);
        let bitcode = msvc_cc(&t, &format!("d-{label}.cpp"), &maker, &[mode]);
        for (order, first, second) in [("native-first", &native, &bitcode), ("bitcode-first", &bitcode, &native)] {
            let inputs = [runtime.as_path(), first.as_path(), second.as_path(), kernel32.as_path()];
            let [(reference, expected), (bald, actual)] = link_both(&t, &format!("{label}-{order}"), &inputs);
            assert!(reference.status.success(), "reference: {}", String::from_utf8_lossy(&reference.stderr));
            assert!(
                bald.status.success(),
                "{mode} {order}: bald refuses the shared vftable COMDAT: {}",
                String::from_utf8_lossy(&bald.stderr)
            );
            if let Some(code) = exit_code(&expected) {
                assert_eq!(code, 42, "reference run");
                assert_eq!(exit_code(&actual), Some(42), "{mode} {order}");
            }
        }
    }
}

/// lld-link resolves bitcode symbols when it reads the bitcode file, so the
/// strong bitcode `hook` is already defined when the two native weak externals
/// arrive; they lose, the link succeeds and `pmain` returns the strong 42.
/// `/OPT:NOREF`, native objects that also call `hook`, a native strong object
/// first, or one native weak copy link as LLD does.
#[test]
fn lld_strong_bitcode_definition_read_first_beats_two_native_weak_definitions() {
    if !tools() || !super_tools() {
        eprintln!("skipping: clang, clang++ or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let runtime = msvc_cc(&t, "rt.c", RUNTIME, &[]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let weak = "__attribute__((weak)) int hook(void) { return 7; }\n";
    let first = msvc_cc(&t, "w1.c", &format!("{weak}int tool1(void) {{ return 1; }}\n"), &[]);
    let second = msvc_cc(&t, "w2.c", &format!("{weak}int tool2(void) {{ return 2; }}\n"), &[]);
    for mode in ["-flto", "-flto=thin"] {
        let label = mode.trim_start_matches('-');
        let strong = msvc_cc(
            &t,
            &format!("s-{label}.c"),
            "int hook(void) { return 42; }\nint pmain(void) { return hook(); }\n",
            &[mode],
        );
        let inputs = [runtime.as_path(), strong.as_path(), first.as_path(), second.as_path(), kernel32.as_path()];
        let [(reference, expected), (bald, actual)] = link_both(&t, label, &inputs);
        assert!(reference.status.success(), "reference: {}", String::from_utf8_lossy(&reference.stderr));
        assert!(
            bald.status.success(),
            "{mode}: bald refuses the strong bitcode definition: {}",
            String::from_utf8_lossy(&bald.stderr)
        );
        if let Some(code) = exit_code(&expected) {
            assert_eq!(code, 42, "reference run");
            assert_eq!(exit_code(&actual), Some(42), "{mode}: the strong definition prevails");
        }
    }
}

/// lld-link reads `l.lib` first, so `hook` is lazy when `main.obj`'s weak
/// external arrives; a weak external replaces a lazy symbol without loading its
/// member, and the later reference from `helper.obj` (loaded for `helper`) does
/// not load it either, so the weak default stays and the program exits 7.
#[test]
fn lld_unrelated_bitcode_does_not_make_a_weak_external_load_a_lazy_member() {
    if !tools() || !super_tools() || !bald_test_support_pe::pe::has("llvm-lib") {
        eprintln!("skipping: clang, clang++, llvm-lib or llvm-dlltool missing");
        return;
    }
    let t = P::new();
    let runtime = msvc_cc(&t, "rt.c", RUNTIME, &[]);
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let strong = msvc_cc(&t, "strong.c", "int hook(void) { return 42; }\n", &[]);
    let helper = msvc_cc(&t, "helper.c", "int hook(void);\nint helper(void) { return hook(); }\n", &[]);
    let library = t.llvm_lib("l.lib", &[&strong, &helper]);
    let main = msvc_cc(
        &t,
        "main.c",
        "int helper(void);\n__attribute__((weak)) int hook(void) { return 7; }\n\
         int pmain(void) { return helper(); }\n",
        &[],
    );
    for mode in ["-flto", "-flto=thin"] {
        let label = mode.trim_start_matches('-');
        let bitcode = msvc_cc(&t, &format!("bc-{label}.c"), "int bc_value(void) { return 1; }\n", &[mode]);
        let inputs = [library.as_path(), runtime.as_path(), main.as_path(), bitcode.as_path(), kernel32.as_path()];
        let [(reference, expected), (bald, actual)] = link_both(&t, label, &inputs);
        assert!(reference.status.success(), "reference: {}", String::from_utf8_lossy(&reference.stderr));
        assert!(bald.status.success(), "bald {mode}: {}", String::from_utf8_lossy(&bald.stderr));
        let bytes = |image: &Path| pe_section_bytes(image, b".text");
        let strong_body = |image: &Path| {
            // `mov eax, 42; ret` exists only where the strong member was loaded.
            bytes(image).windows(6).any(|w| w == [0xb8, 42, 0, 0, 0, 0xc3])
        };
        assert!(!strong_body(&expected), "reference keeps the strong member out");
        assert_eq!(strong_body(&actual), strong_body(&expected), "{mode}: l.lib(strong.obj) stays unloaded");
        if let Some(code) = exit_code(&expected) {
            assert_eq!(code, 7, "reference run");
            assert_eq!(exit_code(&actual), Some(7), "{mode}: hook stays the weak default");
        }
    }
}
