#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, readobj, run};
use std::path::{Path, PathBuf};
use std::process::Command;

/// GNU ld 2.44 for x86_64 MinGW, the GNU personality's reference.
const GNU_LD: &str = "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld";

fn tools(extra: &[&str]) -> bool {
    for tool in ["llvm-mc", "llvm-readobj"].iter().chain(extra) {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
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

/// DLL names and symbols of an image's imports.
fn imports(image: &Path) -> Vec<String> {
    readobj(&["--coff-imports"], image)
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("Name: ") || line.starts_with("Symbol: "))
        .map(str::to_string)
        .collect()
}

/// GNU ld 2.44's import members tie each import to its DLL through relocations:
/// a function member's `.idata$7` holds an ADDR32NB to `_head_<dll>`, and the
/// head's `.idata$2` relocates against the tail's `<dll>_iname`. `strip
/// --strip-unneeded` (binutils or llvm-objcopy) keeps every symbol a relocation
/// needs, so the stripped import library still pulls the head and the image
/// still imports the DLL.
#[test]
fn gnu_import_library_survives_strip_unneeded() {
    if !tools(&["x86_64-w64-mingw32-strip"]) {
        return;
    }
    let t = P::new();
    let library = t.assemble(
        "d",
        "x86_64-w64-mingw32",
        "\t.text\n\t.def f1; .scl 2; .type 32; .endef\n\t.globl f1\nf1:\n\tretq\n",
    );
    let consumer = t.assemble("consumer", "x86_64-w64-mingw32", ".text\n.globl entry\nentry:\ncallq f1\nretq\n");
    let mut makers: Vec<(&str, Command)> = vec![("bald", bald_as(&t, "x86_64-w64-mingw32-ld"))];
    if Path::new(GNU_LD).exists() {
        makers.insert(0, ("gnu", Command::new(GNU_LD)));
    }
    for (maker, mut command) in makers {
        let implib = t.path(&format!("lib{maker}.dll.a"));
        run(command
            .args(["--shared", "-e0", "-o"])
            .arg(t.path(&format!("{maker}.dll")))
            .arg("--out-implib")
            .arg(&implib)
            .arg(&library));
        run(Command::new("x86_64-w64-mingw32-strip").arg("--strip-unneeded").arg(&implib));
        let image: PathBuf = t.path(&format!("{maker}-client.exe"));
        run(bald_as(&t, "x86_64-w64-mingw32-ld").args(["-e", "entry", "-o"]).arg(&image).arg(&consumer).arg(&implib));
        assert_eq!(
            imports(&image),
            [format!("Name: {maker}.dll"), "Symbol: f1 (0)".to_string()],
            "{maker}'s stripped import library"
        );
    }
}

#[test]
fn gnu_gc_keeps_functions_of_kept_comdat_unwind_entries() {
    if !tools(&[]) {
        return;
    }
    let t = P::new();
    let object = t.assemble(
        "m",
        "x86_64-w64-mingw32",
        "\t.section .text$f,\"x\"\n\t.linkonce discard\n\t.globl f\n\t.def f; .scl 2; .type 32; .endef\n\
         \t.seh_proc f\nf:\n\t.seh_endprologue\n\tret\n\t.seh_endproc\n\
         \t.text\n\t.globl start\n\t.def start; .scl 2; .type 32; .endef\n\
         \t.seh_proc start\nstart:\n\t.seh_endprologue\n\txorl %eax, %eax\n\tret\n\t.seh_endproc\n",
    );
    let starts = |image: &Path| -> Vec<u64> {
        readobj(&["--unwind"], image)
            .lines()
            .filter_map(|line| line.trim().strip_prefix("StartAddress: "))
            .map(|rest| {
                let hex = rest.rsplit_once("(0x").map(|(_, hex)| hex.trim_end_matches(')')).unwrap();
                u64::from_str_radix(hex, 16).unwrap()
            })
            .collect()
    };
    let mut linkers = vec![("bald", bald_as(&t, "x86_64-w64-mingw32-ld"))];
    if Path::new(GNU_LD).exists() {
        linkers.insert(0, ("gnu", Command::new(GNU_LD)));
    }
    for (name, mut linker) in linkers {
        let image = t.path(&format!("{name}.exe"));
        run(linker.args(["--gc-sections", "-e", "start", "-o"]).arg(&image).arg(&object));
        let entries = starts(&image);
        assert_eq!(entries.len(), 2, "{name}: {entries:x?}");
        assert!(
            entries.iter().all(|&start| start >= 0x1_4000_1000),
            "{name}: unwind entries outside .text: {entries:x?}"
        );
        assert_ne!(entries[0], entries[1], "{name}: {entries:x?}");
    }
}
