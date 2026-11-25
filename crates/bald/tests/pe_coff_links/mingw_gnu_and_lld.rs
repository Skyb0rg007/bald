#![cfg(target_os = "linux")]

use crate::support::bald_command;
use crate::support::clang_tools;
use crate::support::gnu_ld;
use crate::support::imported_dlls;
use crate::support::text;
use bald_test_support_pe::pe::P;
use std::path::Path;
use std::process::Command;

/// GNU ld links a program that imports from one DLL named directly on the
/// command line (pe-dll.c's implied import library) and from another through an
/// import library, with a `-T` script whose `.idata` output section lists the
/// `.idata$2`..`.idata$7` groups as GNU's default script does; the image
/// imports from both DLLs.
#[test]
fn gnu_script_idata_holds_a_directly_linked_dll_beside_import_libraries() {
    if !clang_tools(&[]) {
        return;
    }
    let t = P::new();
    let target = "x86_64-w64-mingw32";
    let lib = t.cc_target(target, "lib.c", "int get(void) { return 2; }\n");
    let lib2 = t.cc_target(target, "lib2.c", "int get2(void) { return 5; }\n");
    let app =
        t.cc_target(target, "app.c", "int get(void);\nint get2(void);\nint start(void) { return get() + get2(); }\n");
    let script = t.path("idata.x");
    std::fs::write(
        &script,
        "SECTIONS\n{\n  .text __image_base__ + __section_alignment__ : { *(.text) *(.text$*) }\n  \
         .data BLOCK(__section_alignment__) : { *(.data) *(.rdata) *(.rdata$*) }\n  \
         .idata BLOCK(__section_alignment__) :\n  {\n    KEEP (SORT(*)(.idata$2))\n    \
         KEEP (SORT(*)(.idata$3))\n    LONG (0); LONG (0); LONG (0); LONG (0); LONG (0);\n    \
         . = ALIGN(8);\n    KEEP (SORT(*)(.idata$4))\n    __IAT_start__ = .;\n    SORT(*)(.idata$5)\n    \
         __IAT_end__ = .;\n    KEEP (SORT(*)(.idata$6))\n    KEEP (SORT(*)(.idata$7))\n  }\n  \
         .reloc BLOCK(__section_alignment__) : { *(.reloc) }\n}\n",
    )
    .unwrap();
    for (dll, object, implib) in [("lib.dll", &lib, None), ("lib2.dll", &lib2, Some("lib2.a"))] {
        let mut command = bald_command(&t, "x86_64-w64-mingw32-ld");
        command.args(["-m", "i386pep", "--dll", "-e", "0", "--export-all-symbols", "-o"]).arg(t.path(dll)).arg(object);
        if let Some(implib) = implib {
            command.arg("--out-implib").arg(t.path(implib));
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{dll}: {}", text(&output));
    }
    let link = |program: &mut Command, image: &Path| {
        program
            .args(["-m", "i386pep", "-e", "start", "-o"])
            .arg(image)
            .arg(&app)
            .arg(t.path("lib.dll"))
            .arg(t.path("lib2.a"))
            .arg("-T")
            .arg(&script)
            .output()
            .unwrap()
    };
    if gnu_ld().exists() {
        let reference = t.path("ref.exe");
        let output = link(&mut Command::new(gnu_ld()), &reference);
        assert!(output.status.success(), "GNU ld: {}", text(&output));
        assert_eq!(imported_dlls(&reference), ["lib2.dll", "lib.dll"]);
    }
    let image = t.path("bald.exe");
    let output = link(&mut bald_command(&t, "x86_64-w64-mingw32-ld"), &image);
    assert!(output.status.success(), "bald: {}", text(&output));
    let mut dlls = imported_dlls(&image);
    dlls.sort();
    assert_eq!(dlls, ["lib.dll", "lib2.dll"]);
}

/// GNU ld turns a DLL input into an implied import library whose members are
/// named after the DLL its export directory names (`alpha_dll_d000000.o`) and
/// sorts the `.idata$N` groups by those names (`SORT(*)`), so the import
/// descriptors follow the DLL names: with `z/alpha.dll` and `a/zeta.dll`,
/// alpha.dll comes first whichever order or directory the command line uses.
/// The descriptor order is the loader's load order and, for independent DLLs,
/// the order their DllMain and constructors run in.
#[test]
fn gnu_direct_dll_import_descriptors_follow_the_dll_names() {
    if !clang_tools(&[]) {
        return;
    }
    let t = P::new();
    let target = "x86_64-w64-mingw32";
    let alpha = t.cc_target(target, "alpha.c", "int get(void) { return 2; }\n");
    let zeta = t.cc_target(target, "zeta.c", "int get2(void) { return 5; }\n");
    let app =
        t.cc_target(target, "app.c", "int get(void);\nint get2(void);\nint start(void) { return get() + get2(); }\n");
    for (dir, dll, object) in [("z", "alpha.dll", &alpha), ("a", "zeta.dll", &zeta)] {
        std::fs::create_dir_all(t.path(dir)).unwrap();
        let output = bald_command(&t, "x86_64-w64-mingw32-ld")
            .args(["-m", "i386pep", "--dll", "-e", "0", "--export-all-symbols", "-o"])
            .arg(t.path(dir).join(dll))
            .arg(object)
            .output()
            .unwrap();
        assert!(output.status.success(), "{dll}: {}", text(&output));
    }
    let link = |program: &mut Command, image: &Path| {
        let output = program
            .current_dir(t.dir.path())
            .args(["-m", "i386pep", "-e", "start", "-o"])
            .arg(image)
            .arg(&app)
            .args(["-La", "-Lz", "-lzeta", "-lalpha"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output));
        imported_dlls(image)
    };
    if gnu_ld().exists() {
        assert_eq!(link(&mut Command::new(gnu_ld()), &t.path("ref.exe")), ["alpha.dll", "zeta.dll"], "GNU ld");
    }
    assert_eq!(link(&mut bald_command(&t, "x86_64-w64-mingw32-ld"), &t.path("bald.exe")), ["alpha.dll", "zeta.dll"]);
}
