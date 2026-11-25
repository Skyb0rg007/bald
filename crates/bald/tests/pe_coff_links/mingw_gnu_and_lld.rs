//! Round-10 MinGW audit: GNU PE personality (`x86_64-w64-mingw32-ld`) and
//! ld.lld's MinGW mode against GNU ld 2.44 and LLD 23, reduced from MinGW
//! program builds to small inputs.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, readobj};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// GNU ld 2.44 for x86_64 MinGW, the GNU personality's reference.
const GNU_LD: &str = "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld";

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map_or_else(|| PathBuf::from(GNU_LD), PathBuf::from)
}

fn tools(extra: &[&str]) -> bool {
    for tool in ["clang", "llvm-readobj"].iter().chain(extra) {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

/// bald run under `name` (a symlink in the test directory).
fn bald_as(t: &P, name: &str) -> Command {
    let link = t.path(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0");
    command
}

fn text(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

/// The DLL names of `image`'s import directory, in order.
fn imported_dlls(image: &Path) -> Vec<String> {
    readobj(&["--coff-imports"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(str::to_string)
        .collect()
}

/// Severity: rejection. Input: real-script:GNU ld's own `i386pep` default
/// script (`ld --verbose`), which projects copy to adjust their layout.
///
/// GNU ld links a program that imports from one DLL named directly on the
/// command line (pe-dll.c's implied import library) and from another
/// through an import library, with a `-T` script whose `.idata` output
/// section lists the `.idata$2`..`.idata$7` groups as GNU's default script
/// does; the image imports from both DLLs. Bald overlays the synthetic
/// table it plans for the direct DLL onto the script's `.idata` output
/// section without reserving room for it and stops with "internal-invariant:
/// PE import-table buffer is 117 bytes, but the plan requires 190". Without
/// `-T`, or with only import libraries, the same link succeeds.
#[test]
fn gnu_script_idata_holds_a_directly_linked_dll_beside_import_libraries() {
    if !tools(&[]) {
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
        let mut command = bald_as(&t, "x86_64-w64-mingw32-ld");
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
    let output = link(&mut bald_as(&t, "x86_64-w64-mingw32-ld"), &image);
    assert!(output.status.success(), "bald: {}", text(&output));
    let mut dlls = imported_dlls(&image);
    dlls.sort();
    assert_eq!(dlls, ["lib.dll", "lib2.dll"]);
}

/// Severity: runtime. Input: compiler-generated (a MinGW program linked
/// straight against two DLLs found in different `-L` directories, e.g.
/// `-L/opt/sdl/bin -lSDL2 -L../zlib/bin -lzlib1`).
///
/// GNU ld turns a DLL input into an implied import library whose members
/// are named after the DLL its export directory names (`alpha_dll_d000000.o`)
/// and sorts the `.idata$N` groups by those names (`SORT(*)`), so the import
/// descriptors follow the DLL names: with `z/alpha.dll` and `a/zeta.dll`,
/// alpha.dll comes first whichever order or directory the command line
/// uses. Bald orders a directly linked DLL's descriptor by the path it was
/// found under, so zeta.dll (`a/...`) comes first. The descriptor order is
/// the loader's load order and, for independent DLLs, the order their
/// DllMain and constructors run in (under Wine a GNU-linked program runs
/// alpha's DllMain first, the bald-linked one zeta's), and what `objdump -p`
/// lists.
#[test]
fn gnu_direct_dll_import_descriptors_follow_the_dll_names() {
    if !tools(&[]) {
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
        let output = bald_as(&t, "x86_64-w64-mingw32-ld")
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
    assert_eq!(link(&mut bald_as(&t, "x86_64-w64-mingw32-ld"), &t.path("bald.exe")), ["alpha.dll", "zeta.dll"]);
}
