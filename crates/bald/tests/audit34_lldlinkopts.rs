//! Round-34 audit (LLDLINKOPTS): the effect of lld-link options and
//! directives on the image, compared with LLD 23.1.1's lld-link on small
//! x86-64 inputs (llvm-readobj / llvm-objdump of both images).
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, bald_as_lld_link, pe_data_directory, pe_has_section, pe_section, read_u32, tools};
use std::path::{Path, PathBuf};

/// Assemble `source` for `x86_64-pc-windows-msvc` into `<name>.obj`.
fn x64(t: &P, name: &str, source: &str) -> PathBuf {
    t.assemble(name, "x86_64-pc-windows-msvc", source)
}

/// Run bald as lld-link in the test directory with `args`; returns stderr.
fn lld_link(t: &P, args: &[&str]) -> String {
    let output =
        bald_as_lld_link(t.dir.path()).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "bald lld-link failed: {stderr}");
    stderr
}

/// Link `inputs` into `out` as a console program entered at
/// `mainCRTStartup`, no default libraries, plus `extra`.
fn link(t: &P, out: &str, inputs: &[&Path], extra: &[&str]) -> PathBuf {
    let image = t.path(out);
    let mut args = vec![
        "/entry:mainCRTStartup".to_string(),
        "/subsystem:console".to_string(),
        "/nodefaultlib".to_string(),
        format!("/out:{}", image.display()),
    ];
    args.extend(inputs.iter().map(|input| input.display().to_string()));
    args.extend(extra.iter().map(ToString::to_string));
    lld_link(t, &args.iter().map(String::as_str).collect::<Vec<_>>());
    image
}

/// `(VirtualAddress, VirtualSize)` of the section header named `name`.
fn section_extent(image: &Path, name: &[u8]) -> (u32, u32) {
    let file = std::fs::read(image).unwrap();
    let coff = read_u32(&file, 0x3c) as usize + 4;
    let count = u16::from_le_bytes([file[coff + 2], file[coff + 3]]) as usize;
    let optional = u16::from_le_bytes([file[coff + 16], file[coff + 17]]) as usize;
    let headers = coff + 20 + optional;
    (0..count)
        .map(|index| headers + index * 40)
        .find(|&header| {
            let raw = &file[header..header + 8];
            &raw[..raw.iter().position(|&byte| byte == 0).unwrap_or(8)] == name
        })
        .map(|header| (read_u32(&file, header + 12), read_u32(&file, header + 8)))
        .unwrap_or_else(|| panic!("no section {}", String::from_utf8_lossy(name)))
}

const MAIN: &str = ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n";

/// Severity: wrong-output (header bytes). LLD's `Writer.cpp` writes its own
/// 56-byte DOS program (`dosProgram`: the "This program cannot be run in DOS
/// mode." message ending `.$\0\0`, no `\r\r\n`), so `e_lfanew` and the DOS
/// image size (`e_cblp`) are 0x78 and the PE signature starts at 120; LLD 18
/// and 23 agree. Repro: `lld-link a.obj /entry:mainCRTStartup
/// /subsystem:console /nodefaultlib` -> LLD 23 `AddressOfNewExeHeader: 120`,
/// bald 128 (GNU ld's 64-byte link.exe-style program, `mode.\r\r\n$`, used
/// for the lld-link personality too). Offender:
/// crates/bald-pe-write-headers/src/lib.rs `DOS_STUB` / `pe_offset`.
#[test]
fn a34_lldlinkopts_01_lld_link_writes_lld_dos_program() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(&t, "a", MAIN);
    let image = std::fs::read(link(&t, "a.exe", &[&object], &[])).unwrap();
    assert_eq!(read_u32(&image, 0x3c), 0x78, "e_lfanew");
    assert_eq!(u16::from_le_bytes([image[2], image[3]]), 0x78, "e_cblp");
    assert_eq!(&image[0x6c..0x78], b"DOS mode.$\0\0", "LLD's DOS message tail");
    assert_eq!(&image[0x78..0x7c], b"PE\0\0");
}

/// Severity: wrong-output (code layout). Under `/guard:cf` LLD raises to 16
/// bytes only the alignment of the chunks that hold an address-taken
/// function (`Writer::createGuardCFTables`: "Ensure sections referenced in
/// the gfid table are 16-byte aligned"), and import thunks keep their
/// 6-byte size. Repro: a `/guard:cf`-compiled object (`@feat.00` 0x800)
/// whose `.text`, `.text$b` (`q`, listed in `.gfids$y`) and `.text$c` (local
/// `r`) are all byte aligned, `lld-link t2.obj /guard:cf /opt:noref` ->
/// LLD 23: `q` at 0x10, `r` at 0x11, `.text` VirtualSize 0x12; bald aligns
/// every executable input to 16 (`r` at 0x20, size 0x21; with an import
/// thunk, `.text` also ends padded to 16). Offender:
/// crates/bald-pe-section-placement/src/lib.rs `place` (`guard_cf &&
/// IMAGE_SCN_MEM_EXECUTE` -> 16) and bald-pe-write-prepare `prepare_timed`
/// (`thunk_size = 16`).
#[test]
fn a34_lldlinkopts_02_guard_cf_aligns_only_address_taken_chunks() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(
        &t,
        "t2",
        r#"	.def @feat.00; .scl 3; .type 0; .endef
	.globl @feat.00
@feat.00 = 0x800
	.text
	.p2align 0
	.def mainCRTStartup; .scl 2; .type 32; .endef
	.globl mainCRTStartup
mainCRTStartup: ret
	.section .text$b,"xr"
	.p2align 0
	.def q; .scl 2; .type 32; .endef
	.globl q
q: ret
	.section .text$c,"xr"
	.p2align 0
	.def r; .scl 3; .type 32; .endef
r: .byte 0x90
	.section .gfids$y,"dr"
	.symidx q
"#,
    );
    let image = link(&t, "g.exe", &[&object], &["/guard:cf", "/opt:noref"]);
    assert_eq!(section_extent(&image, b".text").1, 0x12, ".text: `r` stays byte aligned right after `q`");
}

/// Severity: wrong-output (layout; an extra section). LLD sizes each
/// `/guard:cf` table from the deduplicated symbols that resolve
/// (`maybeAddRVATable` adds a table chunk only when the set is non-empty),
/// and the entry point counts only if it is a function symbol in an
/// executable section. Repro: a non-CFG object with no relocations and an
/// untyped `mainCRTStartup`, `lld-link t1.obj /guard:cf /opt:noref` -> LLD 23
/// image has only `.text`; bald adds a 4-byte zero `.rdata` (the slot it
/// reserved for the entry before resolving it). With real CFG objects the
/// over-reservation grows `.rdata` (g.c + load config: LLD 0x150, bald
/// 0x17c). Offender: crates/bald-pe-security/src/lib.rs (tables reserved
/// with `entries.len() * 4` before `Security::resolve` resolves/dedups them).
#[test]
fn a34_lldlinkopts_03_guard_tables_take_only_resolved_entries() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(&t, "t1", MAIN);
    let image = link(&t, "g.exe", &[&object], &["/guard:cf", "/opt:noref"]);
    assert!(!pe_has_section(&image, b".rdata"), "no CFG table entries, so no table and no .rdata");
}

/// Severity: wrong-output (layout of `.rdata`). LLD's `Writer::run` adds the
/// linker's own chunks to their output sections (`createMiscChunks`: debug
/// directory and CodeView record, CFG/SafeSEH tables, ...) before
/// `mergeSections` appends every `/merge`d section, the default `.xdata`,
/// `.00cfg`, `.idata` ... merges into `.rdata` included, after them. Repro:
/// `lld-link m1.obj /merge:.foo=.rdata /debug /pdb:x.pdb` (m1 has `.rdata`
/// "RD01" and `.foo` "FOO1") -> LLD 23: `RD01`, debug directory (DebugRVA
/// 0x2004), CodeView record, then `FOO1`; bald puts `FOO1` before the debug
/// directory (DebugRVA 0x2008). Plain `/debug` on clang output moves
/// `.xdata` the same way. Offender: bald-pe-write-prepare synthetic
/// reservations (`reserve_rdata` appends after the merged inputs).
#[test]
fn a34_lldlinkopts_04_merged_sections_follow_linker_chunks() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(
        &t,
        "m1",
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section .foo,\"dr\"\n.ascii \"FOO1\"\n.section .rdata,\"dr\"\n.ascii \"RD01\"\n",
    );
    let pdb = format!("/pdb:{}", t.path("x.pdb").display());
    let image = link(&t, "m.exe", &[&object], &["/merge:.foo=.rdata", "/debug", pdb.as_str()]);
    let (rdata, bytes) = pe_section(&image, b".rdata");
    let foo = bytes.windows(4).position(|w| w == b"FOO1").expect("FOO1 in .rdata") as u64;
    let (debug, _) = pe_data_directory(&image, 6);
    assert_eq!(u64::from(debug), rdata + 4, "debug directory right after RD01");
    assert!(foo > 4 + 28, "merged .foo comes after the debug directory and CodeView record (at {foo:#x})");
}

/// Severity: wrong-output (manifest bytes). Without `/manifestinput`, LLD
/// writes `createDefaultXml()` verbatim, both to `<out>.manifest` and to
/// the `/manifest:embed` RT_MANIFEST resource: an indented, newline-
/// terminated document with `<?xml version="1.0" standalone="yes"?>` and the
/// UAC values as given (default `'asInvoker'`, `'false'`, single quotes).
/// Repro: `lld-link a.obj /manifest` -> LLD 23's `a.exe.manifest` below;
/// bald writes a one-line `<?xml version="1.0" encoding="UTF-8"
/// standalone="yes"?><assembly ...>` with `level="asInvoker"` and no final
/// newline (embedded: resource data 0x16c vs 0x13b bytes). Offender:
/// crates/bald-pe-resources/src/resources.rs `default_manifest`.
#[test]
fn a34_lldlinkopts_05_generated_manifest_is_lld_default_xml() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(&t, "a", MAIN);
    let image = link(&t, "a.exe", &[&object], &["/manifest"]);
    let manifest = std::fs::read_to_string(image.with_extension("exe.manifest")).unwrap();
    let lld = [
        "<?xml version=\"1.0\" standalone=\"yes\"?>",
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"",
        "          manifestVersion=\"1.0\">",
        "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">",
        "    <security>",
        "      <requestedPrivileges>",
        "         <requestedExecutionLevel level='asInvoker' uiAccess='false'/>",
        "      </requestedPrivileges>",
        "    </security>",
        "  </trustInfo>",
        "</assembly>",
        "",
    ]
    .join("\n");
    assert_eq!(manifest, lld);
}

/// A `.res` file holding `entries` (type ID, name ID, data), language 0x409.
fn res_file(entries: &[(u16, u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    // As llvm-rc writes them: the leading null entry has no memory flags.
    let mut record = |size: u32, typ: u16, name: u16, language: u16, data: &[u8]| {
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&32u32.to_le_bytes());
        for word in [0xffff, typ, 0xffff, name] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&if size == 0 { 0u16 } else { 0x30 }.to_le_bytes());
        out.extend_from_slice(&language.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(4), 0);
    };
    record(0, 0, 0, 0, &[]);
    for &(typ, name, data) in entries {
        record(data.len() as u32, typ, name, 0x409, data);
    }
    out
}

/// Severity: wrong-output (resource directory layout). LLD converts `.res`
/// inputs with `WindowsResourceCOFFWriter` (as llvm-cvtres does), which
/// writes the directory tables breadth first: the root, then every type's
/// table, then the name tables, then the language tables. Repro: a `.res`
/// with RCDATA (10) names 1 and 2 and RT_MANIFEST (24) name 5, `lld-link
/// a.obj r.res` -> LLD 23 root entries point at 0x20 and 0x40; bald writes
/// each subtree depth first (type 24's table at 0x70). Offender:
/// crates/bald-pe-resources/src/resources/coff.rs `object` (directory tree).
#[test]
fn a34_lldlinkopts_06_resource_directories_are_breadth_first() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(&t, "a", MAIN);
    let res = t.path("r.res");
    std::fs::write(&res, res_file(&[(10, 1, b"hello"), (10, 2, b"w"), (24, 5, b"<assembly/>")])).unwrap();
    let image = link(&t, "r.exe", &[&object, &res], &[]);
    let (_, rsrc) = pe_section(&image, b".rsrc");
    assert_eq!(read_u32(&rsrc, 16 + 4), 0x8000_0020, "RCDATA's table follows the root");
    assert_eq!(read_u32(&rsrc, 24 + 4), 0x8000_0040, "RT_MANIFEST's table follows RCDATA's");
}

/// Severity: wrong-output (resource layout). In LLD's resource object the
/// data is a separate `.rsrc$02` section (default 16-byte alignment) and
/// each data block is padded to 8 bytes, so after a 0x58-byte tree the data
/// starts at 0x60. Repro: one RCDATA "hello", `lld-link a.obj r.res` (or
/// `/manifest:embed` alone) -> LLD 23 data entry RVA `.rsrc`+0x60, section
/// VirtualSize 0x68; bald +0x58, 0x60. Offender:
/// crates/bald-pe-resources/src/resources/coff.rs `object` and
/// resources.rs `manifest_object` (data appended right after the tree).
#[test]
fn a34_lldlinkopts_07_resource_data_is_16_aligned_and_8_padded() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(&t, "a", MAIN);
    let res = t.path("r.res");
    std::fs::write(&res, res_file(&[(10, 1, b"hello")])).unwrap();
    let image = link(&t, "r.exe", &[&object, &res], &[]);
    let (rva, rsrc) = pe_section(&image, b".rsrc");
    assert_eq!(u64::from(read_u32(&rsrc, 0x48)), rva + 0x60, "data entry RVA");
    assert_eq!(section_extent(&image, b".rsrc").1, 0x68, ".rsrc VirtualSize");
}

/// Severity: wrong-output (export table layout). LLD's `EdataContents`
/// places the DLL name right after the export directory, then the address,
/// name-pointer and ordinal tables, then the export names (LLD 18 and 23).
/// Repro: `lld-link /dll /noentry dll.obj /export:fx` -> LLD 23 Name RVA =
/// directory + 0x28; bald writes the name last (GNU ld's order). Offender:
/// bald-pe-write-exports (export table builder).
#[test]
fn a34_lldlinkopts_08_export_dll_name_follows_the_directory() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(&t, "d", ".text\n.globl fx\nfx: ret\n");
    let image = t.path("x.dll");
    let out = format!("/out:{}", image.display());
    lld_link(&t, &["/dll", "/noentry", "/nodefaultlib", "/export:fx", out.as_str(), object.to_str().unwrap()]);
    let (edata, _) = pe_data_directory(&image, 0);
    let directory = bald_test_support_pe::pe::read_at_rva(&image, u64::from(edata), 40);
    assert_eq!(read_u32(&directory, 12), edata + 40, "Name RVA");
}
