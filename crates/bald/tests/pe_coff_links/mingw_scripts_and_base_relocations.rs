#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, pe_command, readobj, run};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// GNU ld 2.44 for x86_64 MinGW, the GNU personality's reference.
const GNU_LD: &str = "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld";

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map_or_else(|| PathBuf::from(GNU_LD), PathBuf::from)
}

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

fn output(command: &mut Command) -> Output {
    command.output().unwrap()
}

fn text(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

/// The page RVAs plus offsets of every base relocation in `image`.
fn base_relocations(image: &Path) -> Vec<u64> {
    readobj(&["--coff-basereloc"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Address: 0x"))
        .map(|hex| u64::from_str_radix(hex, 16).unwrap())
        .collect()
}

/// The RVA of `name`'s section and its virtual size.
fn section(image: &Path, name: &str) -> Option<(u64, u64)> {
    let dump = readobj(&["--sections"], image);
    dump.split("Section {").skip(1).find_map(|block| {
        let field = |key: &str| {
            block.lines().map(str::trim).find_map(|line| line.strip_prefix(key)).unwrap_or_default().to_string()
        };
        if field("Name: ").split_whitespace().next() != Some(name) {
            return None;
        }
        let hex = |key: &str| u64::from_str_radix(field(key).trim_start_matches("0x"), 16).unwrap();
        Some((hex("VirtualAddress: "), hex("VirtualSize: ")))
    })
}

/// GNU ld's `pe_create_import_fixup` (pe-dll.c, shared by i386pe and i386pep)
/// resolves an auto-imported reference whose field holds no addend without
/// pseudo-relocations: it emits an extra import descriptor whose address table
/// is the referencing field itself, so the loader writes the variable's address
/// there. A 32-bit import address table entry is exactly a DIR32 field.
#[test]
fn gnu_i386_disabled_pseudo_relocations_bind_dir32_fields_through_the_loader() {
    if !tools(&[]) {
        return;
    }
    let t = P::new();
    let dll = t.assemble(
        "dll",
        "i686-w64-mingw32",
        "\t.text\n\t.globl _DllMainCRTStartup@12\n_DllMainCRTStartup@12:\n\tmovl $1, %eax\n\tretl $12\n\
         \t.data\n\t.globl _counter\n_counter:\n\t.long 42\n",
    );
    let user = t.assemble(
        "user",
        "i686-w64-mingw32",
        "\t.text\n\t.globl _start\n_start:\n\tmovl _counter, %eax\n\tretl\n\
         \t.data\n\t.globl _pc\n_pc:\n\t.long _counter\n",
    );
    let library = t.path("lib.dll");
    let implib = t.path("lib.dll.a");
    run(bald_as(&t, "i686-w64-mingw32-ld")
        .args(["-shared", "-e", "_DllMainCRTStartup@12", "-o"])
        .arg(&library)
        .arg(&dll)
        .arg("--out-implib")
        .arg(&implib));
    let image = t.path("user.exe");
    let link = output(
        bald_as(&t, "i686-w64-mingw32-ld")
            .args(["--disable-runtime-pseudo-reloc", "-e", "_start", "-o"])
            .arg(&image)
            .arg(&user)
            .arg(&implib),
    );
    assert!(link.status.success(), "bald refused the link: {}", text(&link));
    if let Some(mut command) = pe_command(&image) {
        assert_eq!(command.current_dir(t.dir.path()).status().unwrap().code(), Some(42));
    }
}

/// GNU ld creates its `.buildid` input section (debug directory plus CodeView
/// record) and lets the script place it, so the script's `.buildid` output
/// section holds those 0x35 bytes and the debug data directory points at a
/// valid CodeView (RSDS) entry inside it.
#[test]
fn gnu_pe_script_buildid_section_receives_the_debug_directory() {
    if !tools(&[]) {
        return;
    }
    let t = P::new();
    let object = t.assemble(
        "m",
        "x86_64-w64-mingw32",
        "\t.text\n\t.globl start\nstart:\n\tmovq ptr(%rip), %rax\n\tret\n\
         \t.data\nptr:\n\t.quad start\n\
         \t.section .rdata,\"dr\"\n\t.long 1\n",
    );
    let script = t.path("efi.lds");
    std::fs::write(
        &script,
        "SECTIONS\n{\n  .text __image_base__ + 0x1000 : { *(.text) }\n  .rdata BLOCK(__section_alignment__) : { *(.rdata) }\n  \
         .buildid BLOCK(__section_alignment__) : { __note_gnu_build_id_start = .; *(.buildid) __note_gnu_build_id_end = .; }\n  \
         .data BLOCK(__section_alignment__) : { *(.data) }\n  .reloc BLOCK(__section_alignment__) : { *(.reloc) }\n}\n",
    )
    .unwrap();
    let mut linkers: Vec<(&str, Command)> = vec![("bald", bald_as(&t, "x86_64-w64-mingw32-ld"))];
    if gnu_ld().exists() {
        linkers.insert(0, ("gnu", Command::new(gnu_ld())));
    }
    for (linker, mut command) in linkers {
        let image: PathBuf = t.path(&format!("{linker}.efi"));
        run(command.args(["--build-id", "-e", "start", "-T"]).arg(&script).arg(&object).arg("-o").arg(&image));
        let (rva, size) = section(&image, ".buildid").unwrap_or_else(|| panic!("{linker}: no .buildid"));
        let headers = readobj(&["--file-headers"], &image);
        let debug_rva = headers
            .lines()
            .find_map(|line| line.trim().strip_prefix("DebugRVA: 0x"))
            .map(|hex| u64::from_str_radix(hex, 16).unwrap())
            .unwrap();
        assert!(
            size >= 0x1c + 24 && (rva..rva + size).contains(&debug_rva),
            "{linker}: debug directory at {debug_rva:#x} outside .buildid ({rva:#x}, size {size:#x})"
        );
        let debug = readobj(&["--coff-debug-directory"], &image);
        assert!(debug.contains("CodeView (0x2)") && debug.contains("PDBSignature: 0x53445352"), "{linker}: {debug}");
    }
}

/// GNU ld keeps a symbol assigned from `.` outside an output section relative
/// to a section (here to the section that follows: `T`/`D` in `nm`), so `.quad
/// sym` fields get DIR64 base relocations and the symbols stay in the COFF
/// symbol table: all four pointers below are relocated (`.reloc` has entries at
/// 0x2000, 0x2008, 0x2010, 0x2018).
#[test]
fn gnu_pe_script_dot_symbols_outside_sections_stay_relocatable() {
    if !tools(&[]) {
        return;
    }
    let t = P::new();
    let object = t.assemble(
        "r",
        "x86_64-w64-mingw32",
        "\t.text\n\t.globl start\nstart:\n\tret\n\
         \t.data\n\t.quad sym_before\n\t.quad sym_between\n\t.quad sym_inside\n\t.quad sym_after\n",
    );
    let script = t.path("r.lds");
    std::fs::write(
        &script,
        "SECTIONS\n{\n  . = __image_base__ + 0x1000;\n  sym_before = .;\n  .text : { *(.text) sym_inside = .; }\n  \
         . = ALIGN(0x1000);\n  sym_between = .;\n  .data : { *(.data) }\n  sym_after = .;\n  .reloc : { *(.reloc) }\n}\n",
    )
    .unwrap();
    let mut linkers: Vec<(&str, Command)> = vec![("bald", bald_as(&t, "x86_64-w64-mingw32-ld"))];
    if gnu_ld().exists() {
        linkers.insert(0, ("gnu", Command::new(gnu_ld())));
    }
    for (linker, mut command) in linkers {
        let image: PathBuf = t.path(&format!("{linker}.exe"));
        run(command.args(["-e", "start", "-T"]).arg(&script).arg(&object).arg("-o").arg(&image));
        let (data, _) = section(&image, ".data").unwrap();
        let expected: Vec<u64> = (0..4).map(|i| data + 8 * i).collect();
        assert_eq!(base_relocations(&image), expected, "{linker}: base relocations of the four pointers");
    }
}
