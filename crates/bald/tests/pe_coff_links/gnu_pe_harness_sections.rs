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

/// GCC reaches `s` through the `.rdata$.refptr.s` pointer. With runtime
/// pseudo-relocations disabled both linkers auto-import it by making that
/// pointer the import address table of an extra `d.dll` import descriptor (a
/// "singleton IAT"), which the Windows loader fills at load time. GNU ld 2.44
/// places that pointer in a writable section (`.data`, RVA 0x2000 here; it also
/// marks `.text` writable), because the loader only unprotects the IAT data
/// directory (ReactOS/Windows `LdrpSnapIAT`), which covers `.idata` alone.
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

/// GNU ld scans the import library at its position, while `s` is still
/// undefined: auto-import finds `__imp_s` and extracts the member, so the image
/// imports `s` from `d.dll` (and needs that DLL at load time), even though the
/// later object's definition is the one the program binds. With the object
/// first GNU imports nothing.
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
