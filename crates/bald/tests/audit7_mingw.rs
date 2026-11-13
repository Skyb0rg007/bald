//! Round-7 MinGW audit: GNU PE personality (`x86_64-/i686-w64-mingw32-ld`)
//! against GNU ld, reduced from MinGW projects and hand-written PE linker
//! scripts to small inputs.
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

/// Severity: rejection. Input: realistic-asm (what `i686-w64-mingw32-gcc
/// -O1` emits for `extern int counter; int *pc = &counter; int main(void)
/// { return counter; }` against a DLL's `--out-implib` import library, linked
/// with `-Wl,--disable-runtime-pseudo-reloc`: one `IMAGE_REL_I386_DIR32` in
/// `.text` (`movl _counter, %eax`) and one in `.data`).
/// GNU ld's `pe_create_import_fixup` (pe-dll.c, shared by i386pe and
/// i386pep) resolves an auto-imported reference whose field holds no addend
/// without pseudo-relocations: it emits an extra import descriptor whose
/// address table is the referencing field itself, so the loader writes the
/// variable's address there (i686 GNU ld links it and the program exits 42
/// under Wine). bald's GNU personality implements this for x86-64's 64-bit
/// `.refptr` fields only (`bald-pe-image-relocations/src/pseudo_reloc.rs`
/// accepts just `IMAGE_REL_AMD64_ADDR64` when `--disable-runtime-pseudo-reloc`
/// is given) and refuses the i386 link: "auto-import of `_counter` requires
/// runtime pseudo-relocations". A 32-bit import address table entry is
/// exactly a DIR32 field, so nothing prevents the same descriptor there.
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

/// Severity: wrong-output. Input: real-script:xen (Xen's `xen.efi` is linked
/// by `ld -mi386pep --build-id=sha1 ... -T efi.lds`, and its `xen.lds.S`
/// gives the build ID an output section of its own under `#ifdef EFI`:
/// `DECL_SECTION(.buildid) { __note_gnu_build_id_start = .; *(.buildid)
/// __note_gnu_build_id_end = .; }`; reduced to a four-section script).
/// GNU ld creates its `.buildid` input section (debug directory plus
/// CodeView record) and lets the script place it, so the script's
/// `.buildid` output section holds those 0x35 bytes and the debug data
/// directory points at a valid CodeView (RSDS) entry inside it. bald adds
/// its debug directory to the already-laid-out `.buildid` output section
/// (`bald-pe-write-prepare/src/synthetics.rs`, `add_debug_section` reuses
/// the script's index), so the section keeps size 0 and starts where `.data`
/// does, and the debug directory RVA lands on `.data`'s bytes: llvm-readobj
/// reads an entry of type 0 with garbage fields, debuggers and symbol
/// servers find no build ID, and with `--pdb=` instead of `--build-id` the
/// same link fails ("PDB contribution exceeds section").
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

/// Severity: runtime. Input: real-script:xen (Xen's EFI script starts
/// `. = __XEN_VIRT_START + XEN_IMG_OFFSET; _start = .;` before `.text` and
/// marks its 2 MiB regions with `. = ALIGN(MB(2)); __2M_text_end = .;`
/// between output sections; the same shape appears in hand-written PE
/// scripts of firmware and boot loaders; reduced to four such symbols and
/// one pointer to each).
/// GNU ld keeps a symbol assigned from `.` outside an output section
/// relative to a section (here to the section that follows: `T`/`D` in
/// `nm`), so `.quad sym` fields get DIR64 base relocations and the symbols
/// stay in the COFF symbol table: all four pointers below are relocated
/// (`.reloc` has entries at 0x2000, 0x2008, 0x2010, 0x2018). bald makes
/// `sym_before` (assigned before the first section) and `sym_between`
/// (assigned after `. = ALIGN(0x1000)`) absolute: it warns "stripping
/// non-representable symbol", drops them from the symbol table, and writes
/// no base relocation for the two fields. When the loader (ASLR, an EFI
/// loader, Xen's own `efi_arch_relocate_image`) moves the image, those
/// pointers still hold the preferred-base addresses.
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
