//! Round-30 audit of the PE timestamp, PDB reproducibility and incremental
//! registry repairs: MinGW gcc objects against GNU ld 2.44 and clang MSVC
//! objects against the pinned lld-link.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, run};
use std::path::{Path, PathBuf};
use std::process::Command;

const GNU_PE_LD: &str = "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld";

fn gnu_pe_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map_or_else(|| PathBuf::from(GNU_PE_LD), PathBuf::from)
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// The ordinary MinGW build `x86_64-w64-mingw32-gcc -g -o app.exe main.o
/// util.o -Wl,--pdb=app.pdb` names its objects relative to the build
/// directory. GNU ld 2.44's image (CodeView GUID, checksum) is the same
/// whichever directory the build runs in, so two checkouts of a project
/// produce identical executables. Bald's GNU personality hashes the PDB
/// module names into the CodeView GUID, and those are the objects' absolute
/// paths, so the GUID, and with it the image bytes and checksum, change
/// with the working directory whenever an object (or `-L. -lfoo` archive)
/// is named relatively. 5014cfa2f stopped absolutizing only the synthetic
/// `<defsym>`/`<command line>` objects (audit28's case); real relative
/// inputs still leak the build directory. Found by rebuilding a MinGW DLL
/// and program in two build trees. Likely crates: bald-pe-guid-policy
/// (`pdb_names` in the fingerprint) / bald-pe-map (`pdb_names`).
#[test]
fn gnu_pe_pdb_guid_does_not_depend_on_the_directory_of_relative_objects() {
    if (!has("x86_64-w64-mingw32-gcc") && !has("clang")) || !gnu_pe_ld().exists() {
        eprintln!("skipping: MinGW gcc or {GNU_PE_LD} unavailable");
        return;
    }
    let t = P::new();
    let source = "int __stdcall DllMainCRTStartup(void *h, unsigned r, void *p) { return 1; }\n\
         __declspec(dllexport) int answer(void) { return 42; }\n";
    let object = if has("x86_64-w64-mingw32-gcc") {
        t.cc_flags("x86_64-w64-mingw32", "m.c", source, &[])
    } else {
        std::fs::write(t.path("m.c"), source).unwrap();
        let object = t.path("m.o");
        run(Command::new("clang")
            .args(["--target=x86_64-w64-windows-gnu", "-g", "-O1", "-c"])
            .arg(t.path("m.c"))
            .arg("-o")
            .arg(&object));
        object
    };
    let archive = has("llvm-ar");
    if archive {
        std::fs::write(t.path("util.c"), "int util(void){return 17;}\n").unwrap();
        let mut compiler = if has("x86_64-w64-mingw32-gcc") {
            Command::new("x86_64-w64-mingw32-gcc")
        } else {
            let mut c = Command::new("clang");
            c.arg("--target=x86_64-w64-windows-gnu");
            c
        };
        run(compiler.arg("-c").arg(t.path("util.c")).arg("-o").arg(t.path("util.o")));
        run(Command::new("llvm-ar").arg("rcs").arg(t.path("libutil.a")).arg(t.path("util.o")));
    }
    let link = |linker: &Path, dir: &str, with_archive: bool| {
        let dir = t.path(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(&object, dir.join("m.o")).unwrap();
        let mut command = Command::new(linker);
        command
            .current_dir(&dir)
            .args(["-m", "i386pep", "--shared", "-o", "out.dll", "m.o", "--pdb=out.pdb", "--no-insert-timestamp"])
            .env("BALD_CACHE", "0");
        if with_archive {
            std::fs::copy(t.path("libutil.a"), dir.join("libutil.a")).unwrap();
            command.args(["-L.", "-lutil", "-u", "util"]);
        }
        run(&mut command);
        std::fs::read(dir.join("out.dll")).unwrap()
    };
    for with_archive in [false, true].into_iter().filter(|&with_archive| !with_archive || archive) {
        let reference =
            (link(&gnu_pe_ld(), "ref/one", with_archive), link(&gnu_pe_ld(), "ref/two/deeper", with_archive));
        assert!(reference.0 == reference.1, "GNU ld 2.44's image now depends on the build directory");
        let bald = (
            link(&bald_executable(), "bald/one", with_archive),
            link(&bald_executable(), "bald/two/deeper", with_archive),
        );
        assert!(bald.0 == bald.1, "bald's image (CodeView GUID) changes with the build directory");
    }
}
