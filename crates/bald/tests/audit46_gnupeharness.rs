//! Round-46 GNU PE differential harness findings: bald as
//! `x86_64-w64-mingw32-ld` against GNU ld 2.44 for MinGW (buckets from
//! scratchpad/harness/gnupe).
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, run};
use std::path::{Path, PathBuf};
use std::process::Command;

const REFERENCE: &str = "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld";

fn mingw() -> bool {
    if !has("x86_64-w64-mingw32-gcc") || !has("llvm-readobj") {
        eprintln!("skipping: the x86_64 MinGW toolchain or llvm-readobj is unavailable");
        return false;
    }
    true
}

/// A directory holding a symlink named `name` to bald.
fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn reference() -> Option<&'static Path> {
    let path = Path::new(REFERENCE);
    path.is_file().then_some(path)
}

fn gcc(t: &P, name: &str, source: &str) {
    std::fs::write(t.path(&format!("{name}.c")), source).unwrap();
    run(Command::new("x86_64-w64-mingw32-gcc").current_dir(t.path("")).args(["-O1", "-c", &format!("{name}.c")]));
}

fn link(t: &P, linker: &Path, args: &[&str]) {
    run(Command::new(linker).current_dir(t.path("")).args(args).env("BALD_CACHE", "0"));
}

/// (name, RVA, size, characteristics) of each section header.
fn sections(image: &Path) -> Vec<(String, u64, u64, u64)> {
    let text = run(Command::new("llvm-readobj").arg("--sections").arg(image));
    let mut out = Vec::new();
    let (mut name, mut rva, mut size) = (String::new(), 0, 0);
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("Name: ") {
            name = rest.split_whitespace().next().unwrap_or("").to_owned();
        } else if let Some(rest) = line.strip_prefix("VirtualAddress: ") {
            rva = u64::from_str_radix(rest.trim_start_matches("0x"), 16).unwrap();
        } else if let Some(rest) = line.strip_prefix("VirtualSize: ") {
            size = u64::from_str_radix(rest.trim_start_matches("0x"), 16).unwrap();
        } else if let Some(rest) = line.strip_prefix("Characteristics [ (") {
            let chars = u64::from_str_radix(rest.trim_end_matches(')').trim_start_matches("0x"), 16).unwrap();
            out.push((name.clone(), rva, size, chars));
        }
    }
    out
}

/// (DLL name, ImportAddressTableRVA) of each import descriptor.
fn import_address_tables(image: &Path) -> Vec<(String, u64)> {
    let text = run(Command::new("llvm-readobj").arg("--coff-imports").arg(image));
    let mut out = Vec::new();
    let mut dll = String::new();
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("Name: ") {
            dll = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("ImportAddressTableRVA: ") {
            out.push((dll.clone(), u64::from_str_radix(rest.trim_start_matches("0x"), 16).unwrap()));
        }
    }
    out
}

/// Severity: runtime (on Windows: the loader writes an import address into a
/// read-only page). Input: compiler-generated (MinGW GCC 13 `-O1` C: a
/// program reading `extern int s[]` that a DLL exports with
/// `__declspec(dllexport)`, no `dllimport`, linked with
/// `--disable-runtime-pseudo-reloc`; found by the GNU PE harness, bucket
/// `HDR bald+ sec .text CODE X R [exe nrpr]`, config
/// `exe|nrpr|M_U_w_0|dl_D_x_1`).
/// GCC reaches `s` through the `.rdata$.refptr.s` pointer. With runtime
/// pseudo-relocations disabled both linkers auto-import it by making that
/// pointer the import address table of an extra `d.dll` import descriptor
/// (a "singleton IAT"), which the Windows loader fills at load time. GNU ld
/// 2.44 places that pointer in a writable section (`.data`, RVA 0x2000 here;
/// it also marks `.text` writable), because the loader only unprotects the
/// IAT data directory (ReactOS/Windows `LdrpSnapIAT`), which covers `.idata`
/// alone. bald leaves the pointer in read-only `.rdata`, so the second
/// descriptor's IAT lies in a non-writable page outside the IAT directory and
/// the loader's write faults (wine unprotects every thunk array and hides it).
#[test]
fn gnu_singleton_import_address_table_lies_in_a_writable_section() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gcc(&t, "d", "__declspec(dllexport) int s[1] = {7};\n");
    gcc(&t, "m", "extern int s[];\nint start(void) { return s[0]; }\n");
    let bald = bald_as(&t, "x86_64-w64-mingw32-ld");
    // the DLL and its import library come from GNU ld when installed (bald otherwise)
    let dll_linker = reference().map(Path::to_path_buf).unwrap_or_else(|| bald.clone());
    link(&t, &dll_linker, &["-shared", "-e", "0", "d.o", "-o", "d.dll", "--out-implib=libd.dll.a"]);
    let check = |linker: &Path, out: &str| {
        link(&t, linker, &["-e", "start", "--disable-runtime-pseudo-reloc", "m.o", "libd.dll.a", "-o", out]);
        let image = t.path(out);
        let secs = sections(&image);
        let tables = import_address_tables(&image);
        let mut seen = 0;
        for (dll, iat) in tables.iter().filter(|(dll, _)| dll == "d.dll") {
            let (name, _, _, chars) = secs
                .iter()
                .find(|(_, rva, size, _)| (*rva..rva + size).contains(iat))
                .unwrap_or_else(|| panic!("{out}: no section holds {dll}'s IAT at {iat:#x}: {secs:?}"));
            if name == ".idata" {
                // the regular descriptor: its IAT is the IAT data directory, which the loader unprotects
                continue;
            }
            assert!(
                chars & 0x8000_0000 != 0,
                "{out}: the singleton import address table of {dll} at {iat:#x} lies in {name} ({chars:#x}), \
                 which is not writable and outside the IAT directory; GNU ld 2.44 places it in a writable \
                 section ({tables:x?})"
            );
            seen += 1;
        }
        assert_eq!(seen, 1, "{out}: one singleton d.dll descriptor outside .idata: {tables:x?}");
    };
    if let Some(reference) = reference() {
        check(reference, "ref.exe");
    }
    check(&bald, "bald.exe");
}

/// The `Symbol:` names of each import descriptor, as (DLL, name) pairs.
fn imported(image: &Path) -> Vec<(String, String)> {
    let text = run(Command::new("llvm-readobj").arg("--coff-imports").arg(image));
    let mut out = Vec::new();
    let mut dll = String::new();
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("Name: ") {
            dll = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("Symbol: ") {
            out.push((dll.clone(), rest.split(' ').next().unwrap_or("").to_owned()));
        }
    }
    out
}

/// Severity: wrong-output (import table / DLL dependency). Input:
/// compiler-generated (MinGW GCC 13 `-O1` C: a program reading
/// `extern int s[]` without `dllimport`, linked as `main.o libd.dll.a
/// other.o`, where the GNU-made import library of a DLL exporting `s` comes
/// before an object that defines `s` itself; found by the GNU PE harness,
/// bucket `IMPORT bald- dl_D_D_1!s [exe]`, 30 configs over the dllexport,
/// auto-export and dlltool import libraries, e.g.
/// `exe|-|M_U_w_0|dl_D_D_1|o_D_x_2`).
/// GNU ld scans the import library at its position, while `s` is still
/// undefined: auto-import finds `__imp_s` and extracts the member, so the
/// image imports `s` from `d.dll` (and needs that DLL at load time), even
/// though the later object's definition is the one the program binds.
/// With the object first GNU imports nothing. bald resolves auto-imports only
/// for names still undefined after every object, so its image imports
/// nothing from `d.dll` in either order: the program's DLL dependencies
/// differ from GNU ld's (a missing DLL fails GNU's program at load, not
/// bald's). Plain archives keep GNU's chronology in bald (`libs.a other.o`
/// with `s` in both is GNU's multiple definition in bald too); only the
/// auto-import member is deferred.
#[test]
fn gnu_import_library_member_extracted_before_a_later_definition_stays_imported() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gcc(&t, "d", "__declspec(dllexport) int s[1] = {7};\n");
    gcc(&t, "m", "extern int s[];\nint start(void) { return s[0]; }\n");
    gcc(&t, "o", "int s[1] = {5};\n");
    let bald = bald_as(&t, "x86_64-w64-mingw32-ld");
    let dll_linker = reference().map(Path::to_path_buf).unwrap_or_else(|| bald.clone());
    link(&t, &dll_linker, &["-shared", "-e", "0", "d.o", "-o", "d.dll", "--out-implib=libd.dll.a"]);
    let expected = [("d.dll".to_owned(), "s".to_owned())];
    let check = |linker: &Path, out: &str| {
        link(&t, linker, &["-e", "start", "m.o", "libd.dll.a", "o.o", "-o", out]);
        assert_eq!(
            imported(&t.path(out)),
            expected,
            "{out}: GNU ld extracts the import member for the still-undefined `s` and keeps its import"
        );
    };
    if let Some(reference) = reference() {
        check(reference, "ref.exe");
    }
    check(&bald, "bald.exe");
}

/// Severity: runtime (the DLL reads its weak default instead of the DLL
/// export). Input: compiler-generated (MinGW GCC 13 `-O1` C: a DLL whose
/// object gives `s` a weak default, `__attribute__((weak)) int s[1] = {1};`,
/// linked with the import library of another DLL that exports `s`; found by
/// the GNU PE harness, bucket `BIND s seen by main: ref=dl:s=D bald=o:s=W
/// [dll]`, configs `dll|-|M_U_w_0|o_W_x_1|d{l,a,z,t}_D_D_2`: GNU's DLL prints
/// `s=102` (the other DLL's), bald's `s=101`; as an executable GNU's program
/// stops at start-up with "32 bit pseudo relocation ... out of range").
/// GCC's PE weak definition is a weak external `s` whose default is
/// `.weak.s.<x>`. GNU ld extracts an archive member that defines the name
/// (bald does too: a plain archive's strong `s` replaces the weak default
/// in both linkers), and an import library is no different: its member for
/// `s` is extracted and the import replaces the weak default, so the DLL
/// imports `s` from `d.dll` whichever order the inputs come in (auto-import,
/// a runtime pseudo-relocation patches the default's users). bald keeps the
/// weak default and imports nothing.
#[test]
fn gnu_import_library_definition_replaces_a_weak_default() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gcc(&t, "d", "__declspec(dllexport) int s[1] = {7};\n");
    gcc(
        &t,
        "e",
        "extern int s[];\nint get(void) { return s[0]; }\n\
         void _pei386_runtime_relocator(void) {}\n",
    );
    gcc(&t, "w", "__attribute__((weak)) int s[1] = {1};\n");
    let bald = bald_as(&t, "x86_64-w64-mingw32-ld");
    let dll_linker = reference().map(Path::to_path_buf).unwrap_or_else(|| bald.clone());
    link(&t, &dll_linker, &["-shared", "-e", "0", "d.o", "-o", "d.dll", "--out-implib=libd.dll.a"]);
    let expected = [("d.dll".to_owned(), "s".to_owned())];
    let check = |linker: &Path, out: &str| {
        for inputs in [["e.o", "w.o", "libd.dll.a"], ["e.o", "libd.dll.a", "w.o"]] {
            let mut args = vec!["-shared", "-e", "0", "-o", out];
            args.extend(inputs);
            link(&t, linker, &args);
            assert_eq!(
                imported(&t.path(out)),
                expected,
                "{out} {inputs:?}: GNU ld lets the import library's `s` replace the weak default"
            );
        }
    };
    if let Some(reference) = reference() {
        check(reference, "ref.dll");
    }
    check(&bald, "bald.dll");
}
