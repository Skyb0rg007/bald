#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, header_field, readobj, run};
use std::path::Path;
use std::process::Command;

/// An i386 object with code, read-only data and writable data, the three
/// kinds every C program has.
const I386_OBJECT: &str = r#"
	.text
	.globl _mainCRTStartup
_mainCRTStartup:
	movl _d, %eax
	addl _r, %eax
	ret
	.section .rdata,"dr"
_r:
	.long 1
	.data
	.globl _d
_d:
	.long 2
"#;

fn tools() -> bool {
    if !has("llvm-mc") || !has("llvm-readobj") {
        eprintln!("skipping: llvm-mc or llvm-readobj missing");
        return false;
    }
    true
}

/// The VirtualAddress of the output section `name`, from `llvm-readobj --sections`.
fn section_rva(image: &Path, name: &str) -> String {
    let text = readobj(&["--sections"], image);
    let mut in_section = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Name: ") {
            in_section = rest.split(' ').next() == Some(name);
        } else if in_section && let Some(address) = line.strip_prefix("VirtualAddress: ") {
            return address.to_string();
        }
    }
    panic!("{} has no {name} section", image.display());
}

fn bald_as(t: &P, name: &str) -> Command {
    let link = t.path(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0");
    command
}

/// A PE32 optional header has a BaseOfData field. GNU ld (bfd's coffcode.h
/// takes `data_start` from the output section named `.data`) writes the RVA of
/// `.data`, and LLD 23 (lld-link and ld.lld's MinGW mode) never sets it,
/// leaving 0. PE dumpers and tools that locate the data area from the header
/// see a different value than either reference writes.
#[test]
fn pe32_base_of_data_follows_the_personality() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("data", "i686-w64-mingw32", I386_OBJECT);

    let gnu = t.path("gnu.exe");
    run(bald_as(&t, "i686-w64-mingw32-ld").arg(&object).arg("-o").arg(&gnu));
    assert_eq!(header_field(&gnu, "BaseOfData"), section_rva(&gnu, ".data"), "GNU ld's BaseOfData is the RVA of .data");

    let reference = reference_lld_path(Flavor::LdLld);
    let lld = t.path("lld.exe");
    run(Command::new(&reference).args(["-m", "i386pe"]).arg(&object).arg("-o").arg(&lld));
    let bald_lld = t.path("bald-lld.exe");
    run(bald_as(&t, "ld.lld").args(["-m", "i386pe"]).arg(&object).arg("-o").arg(&bald_lld));
    assert_eq!(header_field(&bald_lld, "BaseOfData"), header_field(&lld, "BaseOfData"), "ld.lld (LLD 23 writes 0)");

    let lld_link = reference_lld_path(Flavor::LldLink);
    let link_args = ["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib", "/safeseh:no"];
    let msvc = t.path("msvc.exe");
    run(Command::new(&lld_link).args(link_args).arg(format!("/out:{}", msvc.display())).arg(&object));
    let bald_msvc = t.path("bald-msvc.exe");
    run(bald_as(&t, "lld-link").args(link_args).arg(format!("/out:{}", bald_msvc.display())).arg(&object));
    assert_eq!(header_field(&bald_msvc, "BaseOfData"), header_field(&msvc, "BaseOfData"), "lld-link (LLD 23 writes 0)");
}

/// For `mingw*` hosts libtool decides whether the linker can build DLLs with
/// `$LD --help 2>&1 | $GREP 'auto-import'`, and sets `ld_shlibs=no` (static
/// libraries only, no DLL and no import library) when the text is missing. GNU
/// ld's help for its `i386pep`/`i386pe` emulations lists
/// `--enable-auto-import`/`--disable-auto-import`, and so does LLD 23's MinGW
/// driver (`ld.lld -m i386pep --help`, what llvm-mingw's
/// `x86_64-w64-mingw32-ld` runs).
#[test]
fn mingw_help_lists_auto_import_for_libtool() {
    let t = P::new();
    let help = |command: &mut Command| {
        let output = command.arg("--help").output().unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr)
    };
    let reference = help(Command::new(reference_lld_path(Flavor::LdLld)).args(["-m", "i386pep"]));
    assert!(reference.contains("auto-import"), "LLD 23's MinGW help lists auto-import");
    let gnu = help(&mut bald_as(&t, "x86_64-w64-mingw32-ld"));
    let lld = help(bald_as(&t, "ld.lld").args(["-m", "i386pep"]));
    assert!(gnu.contains("auto-import"), "x86_64-w64-mingw32-ld --help lacks auto-import");
    assert!(lld.contains("auto-import"), "ld.lld -m i386pep --help lacks auto-import");
}

/// binutils' `dlltool --identify libfoo.dll.a` names the DLL an import library
/// belongs to (libtool's `func_cygming_dll_for_implib` runs it as `$DLLTOOL
/// --identify-strict --identify`). (not an import library?)".
#[test]
fn gnu_import_library_is_identified_by_dlltool() {
    if !tools() || !has("x86_64-w64-mingw32-dlltool") {
        eprintln!("skipping: x86_64-w64-mingw32-dlltool missing");
        return;
    }
    let t = P::new();
    let object = t.assemble(
        "d",
        "x86_64-w64-mingw32",
        "\t.text\n\t.def f1; .scl 2; .type 32; .endef\n\t.globl f1\nf1:\n\tretq\n\t.data\n\t.globl dvar\ndvar:\n\t.long 4\n",
    );
    let implib = t.path("libd1x.dll.a");
    run(bald_as(&t, "x86_64-w64-mingw32-ld")
        .args(["--shared", "-e0", "-o"])
        .arg(t.path("d1x.dll"))
        .arg("--out-implib")
        .arg(&implib)
        .arg(&object));
    let output = Command::new("x86_64-w64-mingw32-dlltool").arg("--identify").arg(&implib).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "d1x.dll",
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Function metadata above matches compiler-generated COFF; GNU auto-export
    // classifies untyped assembly globals as DATA. Exercise a real call thunk.
    // The identified library must also drive both linkers' real import tables.
    let consumer = t.assemble(
        "consumer",
        "x86_64-w64-mingw32",
        ".text\n.globl entry\nentry:\ncallq f1\nmovq __imp_dvar(%rip), %rax\nretq\n",
    );
    for reference in [false, true] {
        let image = t.path(if reference { "reference-client.exe" } else { "bald-client.exe" });
        let mut linker = if reference {
            Command::new(reference_lld_path(Flavor::LdLld))
        } else {
            bald_as(&t, "x86_64-w64-mingw32-ld")
        };
        run(linker.args(["-m", "i386pep", "-e", "entry", "-o"]).arg(&image).arg(&consumer).arg(&implib));
        let imports = readobj(&["--coff-imports"], &image);
        for expected in ["Name: d1x.dll", "Symbol: f1 ", "Symbol: dvar "] {
            assert!(imports.contains(expected), "{imports}");
        }
    }
}

/// DLL names of an image's import descriptors, in directory order.
fn imported_dlls(image: &Path) -> Vec<String> {
    readobj(&["--coff-imports"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(str::to_string)
        .collect()
}

/// dlltool-style import members are grouped `.idata$2`..`$7` sections. GNU ld's
/// script collects them with `SORT(*)(.idata$N)`, which orders inputs by
/// archive name and then by member name, and LLD 23's MinGW mode sorts them the
/// same way, so the import descriptors (and with them the loader's load and
/// DllMain order for independent DLLs, and what `objdump -p` lists) follow the
/// import libraries' file names.
#[test]
fn mingw_import_descriptors_follow_archive_name_order() {
    if !tools() || !has("x86_64-w64-mingw32-dlltool") {
        eprintln!("skipping: x86_64-w64-mingw32-dlltool missing");
        return;
    }
    let t = P::new();
    let implib = |dll: &str, export: &str, archive: &str| {
        let def = t.path(&format!("{dll}.def"));
        std::fs::write(&def, format!("LIBRARY {dll}.dll\nEXPORTS\n{export}\n")).unwrap();
        let made = t.path(archive);
        run(Command::new("x86_64-w64-mingw32-dlltool").arg("-d").arg(&def).arg("-l").arg(&made));
        made
    };
    for count in [1usize, 40] {
        let names = |stem: &str| {
            (0..count).map(|i| if i == 0 { stem.to_string() } else { format!("{stem}_{i}") }).collect::<Vec<_>>()
        };
        let alpha_names = names("alpha_v");
        let zeta_names = names("zeta_v");
        let zeta = implib("zeta", &zeta_names.join("\n"), "libaaa.dll.a");
        let zz = t.path("libzz.dll.a");
        std::fs::rename(&zeta, &zz).unwrap();
        let alpha = implib("alpha", &alpha_names.join("\n"), "libalpha.dll.a");
        let object = t.assemble(
            "start",
            "x86_64-w64-mingw32",
            &format!(
                ".text\n.globl start\nstart:\n{}retq\n",
                zeta_names.iter().chain(&alpha_names).map(|name| format!("callq {name}\n")).collect::<String>()
            ),
        );
        let link = |command: &mut Command, out: &str| {
            let image = t.path(out);
            run(command.args(["-m", "i386pep", "-e", "start", "-o"]).arg(&image).arg(&object).arg(&zz).arg(&alpha));
            let imports = readobj(&["--coff-imports"], &image);
            for name in alpha_names.iter().chain(&zeta_names) {
                assert!(imports.contains(&format!("Symbol: {name} ")), "{imports}");
            }
            imported_dlls(&image)
        };
        let reference = link(&mut Command::new(reference_lld_path(Flavor::LdLld)), "lld.exe");
        assert_eq!(reference, ["alpha.dll", "zeta.dll"], "LLD 23 sorts by archive name");
        assert_eq!(link(&mut bald_as(&t, "x86_64-w64-mingw32-ld"), "gnu.exe"), reference, "GNU personality");
        assert_eq!(link(&mut bald_as(&t, "ld.lld"), "bald-lld.exe"), reference, "ld.lld personality");
    }
}
