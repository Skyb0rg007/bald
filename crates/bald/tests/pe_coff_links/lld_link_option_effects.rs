#![cfg(target_os = "linux")]

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{
    P, bald_as_lld_link, pe_data_directory, pe_has_section, pe_section, read_at_rva, read_u32, tools,
};
use std::path::{Path, PathBuf};

/// Assemble `source` for `x86_64-pc-windows-msvc` into `<name>.obj`.
fn x64(t: &P, name: &str, source: &str) -> PathBuf {
    t.assemble(name, "x86_64-pc-windows-msvc", source)
}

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

/// LLD's `Writer.cpp` writes its own 56-byte DOS program (`dosProgram`: the
/// "This program cannot be run in DOS mode." message ending `.$\0\0`, no
/// `\r\r\n`), so `e_lfanew` and the DOS image size (`e_cblp`) are 0x78 and the
/// PE signature starts at 120; LLD 18 and 23 agree.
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

/// Under `/guard:cf` LLD raises to 16 bytes only the alignment of the chunks
/// that hold an address-taken function (`Writer::createGuardCFTables`: "Ensure
/// sections referenced in the gfid table are 16-byte aligned").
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

/// LLD sizes each `/guard:cf` table from the deduplicated symbols that resolve
/// (`maybeAddRVATable` adds a table chunk only when the set is non-empty), and
/// the entry point counts only if it is a function symbol in an executable
/// section.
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

/// LLD's `Writer::run` adds the linker's own chunks to their output sections
/// (`createMiscChunks`: debug directory and CodeView record, CFG/SafeSEH
/// tables, ...) before `mergeSections` appends every `/merge`d section, the
/// default `.xdata`, `.00cfg`, `.idata` ... merges into `.rdata` included,
/// after them.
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

/// Without `/manifestinput`, LLD writes `createDefaultXml()` verbatim, both to
/// `<out>.manifest` and to the `/manifest:embed` RT_MANIFEST resource: an
/// indented, newline- terminated document with `<?xml version="1.0"
/// standalone="yes"?>` and the UAC values as given (default `'asInvoker'`,
/// `'false'`, single quotes).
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

/// LLD converts `.res` inputs with `WindowsResourceCOFFWriter` (as llvm-cvtres
/// does), which writes the directory tables breadth first: the root, then every
/// type's table, then the name tables, then the language tables.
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

/// In LLD's resource object the data is a separate `.rsrc$02` section (default
/// 16-byte alignment) and each data block is padded to 8 bytes, so after a
/// 0x58-byte tree the data starts at 0x60.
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

/// LLD's `EdataContents` places the DLL name right after the export directory,
/// then the address, name-pointer and ordinal tables, then the export names
/// (LLD 18 and 23).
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
    let directory = read_at_rva(&image, u64::from(edata), 40);
    assert_eq!(read_u32(&directory, 12), edata + 40, "Name RVA");
}

/// LLD gives each import thunk its machine's alignment: `ImportThunkChunkX64`
/// 16 ("all branch targets should be 16-byte aligned. MSVC linker does this
/// too"), ARM64 4, x86 1 (LLD 18 and 23 agree).
#[test]
fn a34_lldlinkopts_11_import_thunks_take_lld_alignment() {
    if !tools() {
        return;
    }
    let t = P::new();
    std::fs::write(t.path("k.def"), "LIBRARY k.dll\nEXPORTS\n  kf1\n  kf2\n").unwrap();
    let cases = [
        ("x64", "x86_64-pc-windows-msvc", "mainCRTStartup", "call kf1\ncall kf2\nret", 0x26),
        ("arm64", "aarch64-pc-windows-msvc", "mainCRTStartup", "bl kf1\nbl kf2\nret", 0x24),
        ("x86", "i686-pc-windows-msvc", "_mainCRTStartup", "call _kf1\ncall _kf2\nret", 0x17),
    ];
    for (machine, triple, entry, body, size) in cases {
        let lib = t.path(&format!("k_{machine}.lib"));
        let status = std::process::Command::new("llvm-lib")
            .arg(format!("/def:{}", t.path("k.def").display()))
            .arg(format!("/machine:{machine}"))
            .arg(format!("/out:{}", lib.display()))
            .status()
            .unwrap();
        assert!(status.success());
        let object = t.assemble(machine, triple, &format!(".text\n.globl {entry}\n{entry}:\n{body}\n"));
        let image = link(&t, &format!("{machine}.exe"), &[&object, &lib], &["/safeseh:no"]);
        assert_eq!(section_extent(&image, b".text").1, size, "{machine} .text VirtualSize");
    }
}

/// When lld-link writes a COFF symbol table (`/debug:dwarf`, MinGW),
/// `Writer::createSymbolAndStringTable` adds the long output-section names to the
/// string table first and the symbol names after them (LLD 18 and 23).
#[test]
fn a34_lldlinkopts_12_section_names_lead_the_string_table() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object =
        x64(&t, "st", ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section .debug_xyzzy,\"dr\"\n.byte 2\n");
    let image = std::fs::read(link(&t, "st.exe", &[&object], &["/debug:dwarf"])).unwrap();
    let coff = read_u32(&image, 0x3c) as usize + 4;
    let count = u16::from_le_bytes([image[coff + 2], image[coff + 3]]) as usize;
    let optional = u16::from_le_bytes([image[coff + 16], image[coff + 17]]) as usize;
    let names: Vec<&[u8]> = (0..count).map(|index| &image[coff + 20 + optional + index * 40..][..8]).collect();
    assert!(
        names.contains(&b"/4\0\0\0\0\0\0".as_slice()),
        "`.debug_xyzzy` is the string table's first entry: {names:?}"
    );
}

/// LLD's `.drectve` `/entry:` handler adds the name as a GC root (`addGCRoot`:
/// undefined, pulls the archive member defining it, kept live) even when the
/// command line or a later `/entry` chooses another entry point.
#[test]
fn a34_lldlinkopts_13_directive_entry_is_a_root_even_when_overridden() {
    if !tools() {
        return;
    }
    let t = P::new();
    let main = x64(&t, "m1", MAIN);
    let directive = x64(&t, "dr", ".section .drectve,\"yn\"\n.ascii \" /entry:foo\"\n");
    let member = x64(&t, "fm", ".text\n.globl foo\nfoo: nop\nret\n.data\n.ascii \"FOOMEMBER\"\n");
    let lib = t.llvm_lib("fm.lib", &[&member]);
    let image = link(&t, "e.exe", &[&main, &directive, &lib], &[]);
    assert!(pe_has_section(&image, b".data"), "the member defining the directive's entry is linked");
}

/// LLD 23 (`DLL.cpp`) emits each x64 `__imp_load_<name>` thunk (`lea rax,
/// [rip+slot]; jmp __tailMerge_<dll>`, 12 bytes, unaligned) right after the
/// import thunks and then `__tailMerge_<dll>` as `tailMergeX64`: `mov [rsp+8],
/// rcx; mov [rsp+10h], rdx; mov [rsp+18h], r8; mov [rsp+20h], r9; sub rsp, 68h;
/// ...`.
#[test]
fn a34_lldlinkopts_14_delay_load_code_is_lld_tail_merge() {
    if !tools() {
        return;
    }
    let t = P::new();
    std::fs::write(t.path("k.def"), "LIBRARY k.dll\nEXPORTS\n  kf1\n  kf2\n").unwrap();
    let lib = t.path("k.lib");
    let status = std::process::Command::new("llvm-lib")
        .arg(format!("/def:{}", t.path("k.def").display()))
        .arg("/machine:x64")
        .arg(format!("/out:{}", lib.display()))
        .status()
        .unwrap();
    assert!(status.success());
    let object = x64(
        &t,
        "a",
        ".text\n.globl mainCRTStartup\nmainCRTStartup: call kf1\ncall kf2\nret\n.globl __delayLoadHelper2\n__delayLoadHelper2: ret\n",
    );
    let image = link(&t, "d.exe", &[&object, &lib], &["/delayload:k.dll"]);
    let (_, text) = pe_section(&image, b".text");
    const TAIL_MERGE: [u8; 24] = [
        0x48, 0x89, 0x4C, 0x24, 0x08, 0x48, 0x89, 0x54, 0x24, 0x10, 0x4C, 0x89, 0x44, 0x24, 0x18, 0x4C, 0x89, 0x4C,
        0x24, 0x20, 0x48, 0x83, 0xEC, 0x68,
    ];
    let helper = text.windows(TAIL_MERGE.len()).position(|w| w == TAIL_MERGE);
    let load_thunk = text.windows(3).position(|w| w == [0x48, 0x8d, 0x05]);
    assert!(helper.is_some(), "LLD's tailMergeX64 in .text");
    assert!(load_thunk < helper, "load thunks precede the helper");
}

/// An import library for `k.dll` exporting kf1 and kf2, for `machine`.
fn k_lib(t: &P, machine: &str) -> PathBuf {
    let def = t.path("k.def");
    std::fs::write(&def, "LIBRARY k.dll\nEXPORTS\n  kf1\n  kf2\n").unwrap();
    let lib = t.path(&format!("k_{machine}.lib"));
    let status = std::process::Command::new("llvm-lib")
        .arg(format!("/def:{}", def.display()))
        .arg(format!("/machine:{machine}"))
        .arg(format!("/out:{}", lib.display()))
        .status()
        .unwrap();
    assert!(status.success());
    lib
}

/// LLD's `DelayLoadContents::create` makes each module handle a `NullChunk(8)`
/// and ends the delay IAT and name table with 8-byte null chunks, on every
/// machine (LLD 18 and 23).
#[test]
fn a34_lldlinkopts_15_i386_delay_handles_and_terminators_are_8_bytes() {
    if !tools() {
        return;
    }
    let t = P::new();
    let lib = k_lib(&t, "x86");
    let object = t.assemble(
        "a",
        "i686-pc-windows-msvc",
        ".text\n.globl _mainCRTStartup\n_mainCRTStartup: call _kf1\ncall _kf2\nret\n.globl ___delayLoadHelper2@8\n___delayLoadHelper2@8: ret $8\n",
    );
    let image = link(&t, "d.exe", &[&object, &lib], &["/delayload:k.dll", "/safeseh:no"]);
    let (delay, _) = pe_data_directory_32(&image, 13);
    let descriptor = read_at_rva(&image, u64::from(delay), 32);
    let (handle, iat) = (read_u32(&descriptor, 8), read_u32(&descriptor, 12));
    assert_eq!(iat - handle, 8, "module handle is 8 bytes");
}

/// PE32 data directory `index` as `(rva, size)`.
fn pe_data_directory_32(image: &Path, index: usize) -> (u32, u32) {
    let file = std::fs::read(image).unwrap();
    let optional = read_u32(&file, 0x3c) as usize + 24;
    assert_eq!(&file[optional..optional + 2], &0x10bu16.to_le_bytes());
    let at = optional + 96 + index * 8;
    (read_u32(&file, at), read_u32(&file, at + 4))
}

/// The identical nonleaf resolver adjusts SP by224 and calls
/// __delayLoadHelper2; treating it as a leaf cannot recover its caller during
/// an exception or stack walk.
#[test]
fn a34_lldlinkopts_16_arm64_delay_helper_has_precise_unwind() {
    if !tools() {
        return;
    }
    let t = P::new();
    let lib = k_lib(&t, "arm64");
    // LLVM independently assembles the frame/epilogue annotations for the
    // exact resolver body. Compare its encoded metadata, not an emitter constant.
    let annotated = t.assemble(
        "expected",
        "aarch64-pc-windows-msvc",
        include_str!("../../../bald-pe-import/tests/fixtures/arm64_delay_unwind.s"),
    );
    let expected_path = t.path("expected.xdata");
    let dump = std::process::Command::new("llvm-objcopy")
        .arg(format!("--dump-section=.xdata={}", expected_path.display()))
        .arg(annotated)
        .output()
        .unwrap();
    assert!(dump.status.success(), "{dump:?}");
    let expected = std::fs::read(expected_path).unwrap();
    assert_eq!(expected.len(), 16);
    for input_unwind in [false, true] {
        let (prologue, epilogue) = if input_unwind {
            (
                ".seh_proc mainCRTStartup\nmainCRTStartup:\n stp x29,x30,[sp,#-16]!\n.seh_save_fplr_x 16\n mov x29,sp\n.seh_set_fp\n.seh_endprologue\n",
                ".seh_startepilogue\n ldp x29,x30,[sp],#16\n.seh_save_fplr_x 16\n ret\n.seh_nop\n.seh_endepilogue\n.seh_endproc\n",
            )
        } else {
            ("mainCRTStartup:\n", "ret\n")
        };
        let object = t.assemble("a", "aarch64-pc-windows-msvc", &format!(
            ".text\n.globl mainCRTStartup\n{prologue} bl kf1\n bl kf2\n{epilogue}\n.globl __delayLoadHelper2\n__delayLoadHelper2: ret\n"));
        for delay in [false, true] {
            let flags: &[&str] = if delay { &["/delayload:k.dll"] } else { &[] };
            let reference = t.path("reference.exe");
            let mut command = reference_lld(Flavor::LldLink);
            let output = command
                .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
                .arg(format!("/out:{}", reference.display()))
                .args([&object, &lib])
                .args(flags)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            // Retain the actual LLD23 observation separately from Bald's
            // stronger, documented frame-unwind guarantee.
            assert_eq!(pe_data_directory(&reference, 3).1, u32::from(input_unwind) * 8);
            if !input_unwind {
                assert_eq!(pe_data_directory(&reference, 3), (0, 0));
                assert!(!pe_has_section(&reference, b".pdata"));
            }
            for msvc in [false, true] {
                let image = if msvc {
                    let image = t.path("msvc.exe");
                    let output = bald_test_support_pe::pe::bald_msvc("mainCRTStartup", &image)
                        .args([&object, &lib])
                        .args(flags)
                        .env("BALD_CACHE", "0")
                        .output()
                        .unwrap();
                    assert!(output.status.success(), "{output:?}");
                    image
                } else {
                    link(&t, "lld.exe", &[&object, &lib], flags)
                };
                let (rva, size) = pe_data_directory(&image, 3);
                assert_eq!(size, (u32::from(input_unwind) + u32::from(delay)) * 8);
                if size != 0 {
                    let (pdata_rva, pdata) = pe_section(&image, b".pdata");
                    assert_eq!((u64::from(rva), size as usize), (pdata_rva, pdata.len()));
                }
                let rows = if size == 0 { Vec::new() } else { read_at_rva(&image, u64::from(rva), size as usize) };
                let mut prior = None;
                let mut synthetic = 0;
                for row in rows.as_chunks::<8>().0 {
                    let begin = read_u32(row, 0);
                    assert!(prior.is_none_or(|previous| previous < begin));
                    prior = Some(begin);
                    let unwind = read_u32(row, 4);
                    assert_eq!(unwind & 3, 0, "full ARM64 xdata");
                    let xdata = read_at_rva(&image, u64::from(unwind), 16);
                    if read_u32(&xdata, 0) & 0x3ffff != 29 {
                        continue;
                    }
                    synthetic += 1;
                    assert_eq!(xdata, expected, "LLVM frame/epilogue metadata");
                    let epilogue_offset = (read_u32(&xdata, 4) & 0x3ffff) * 4;
                    assert_eq!(epilogue_offset, 108, "the unwind range includes the tail branch");
                    let code = read_at_rva(&image, u64::from(begin), 116);
                    assert_eq!(read_u32(&code, 0), 0xa9b27bfd); //224-byte FP/LR frame.
                    assert_eq!(read_u32(&code, 4), 0x910003fd); //Set FP from SP.
                    assert_eq!(read_u32(&code, 24), 0xf9002be8); //Preserve indirect-result x8.
                    assert_eq!(read_u32(&code, 88), 0xf9402be8);
                    assert_eq!(read_u32(&code, 108), 0xa8ce7bfd); //Epilogue starts at instruction27.
                    assert_eq!(read_u32(&code, 112), 0xd61f0200); //Tail branch.
                }
                assert_eq!(synthetic, usize::from(delay));
            }
        }
    }
}

/// LLD's `ICF::isEligible` folds code, `.pdata`/`.xdata` and vtables, and then
/// "anything else not in an address-significance table" (`!keepUnique`):
/// read-only COMDAT data that no `.llvm_addrsig` entry names is folded under
/// `/OPT:ICF` (the default with `/OPT:REF`).
#[test]
fn a34_lldlinkopts_17_icf_folds_read_only_data_without_address_significance() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(
        &t,
        "icf",
        r#"	.addrsig
	.text
	.globl mainCRTStartup
mainCRTStartup:
	leaq ca(%rip), %rax
	leaq cb(%rip), %rcx
	ret
	.section .rdata,"dr",one_only,ca
	.globl ca
ca: .long 1, 2, 3, 4
	.section .rdata,"dr",one_only,cb
	.globl cb
cb: .long 1, 2, 3, 4
"#,
    );
    let image = link(&t, "i.exe", &[&object], &[]);
    assert_eq!(section_extent(&image, b".rdata").1, 0x10, "ca and cb fold into one copy");
}
