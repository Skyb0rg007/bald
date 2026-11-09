#![cfg(target_os = "linux")]
//! Round-34 audit of ARM64 PE/COFF images (lld-link and `ld.lld -m
//! arm64pe`) against LLD 23.1.1. Objects come from llvm-mc
//! (`aarch64-windows-msvc`) and import libraries from llvm-lib; images are
//! inspected with llvm-readobj and llvm-objdump.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn tools() -> bool {
    ["llvm-mc", "llvm-lib", "llvm-readobj", "llvm-objdump"].into_iter().all(have)
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-pearm64-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn assemble(dir: &Path, name: &str, source: &str) -> String {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = format!("{name}.obj");
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "aarch64-windows-msvc"])
        .arg(&src)
        .arg("-o")
        .arg(dir.join(&obj))
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// An ARM64 import library `<dll stem>.lib` for `dll` exporting `names`.
fn import_lib(dir: &Path, dll: &str, names: &[&str]) -> String {
    let stem = dll.trim_end_matches(".dll");
    let def = dir.join(format!("{stem}.def"));
    std::fs::write(&def, format!("LIBRARY {dll}\nEXPORTS\n{}\n", names.join("\n"))).unwrap();
    let lib = format!("{stem}.lib");
    let out = Command::new("llvm-lib")
        .arg("/machine:arm64")
        .arg(format!("/def:{}", def.display()))
        .arg(format!("/out:{}", dir.join(&lib).display()))
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-lib: {}", String::from_utf8_lossy(&out.stderr));
    lib
}

fn lld_link(dir: &Path, args: &[&str]) -> Output {
    let link = dir.join("lld-link");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    Command::new(link)
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(["/subsystem:console", "/nodefaultlib"])
        .args(args)
        .output()
        .unwrap()
}

/// Link `args` (which name `/out:<image>`) and return the image path.
fn linked(dir: &Path, args: &[&str]) -> PathBuf {
    let out = lld_link(dir, args);
    assert!(out.status.success(), "bald lld-link {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    let image = args.iter().find_map(|a| a.strip_prefix("/out:")).expect("/out:");
    dir.join(image)
}

fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// `llvm-objdump -d --no-show-raw-insn`: `(address, instruction)` lines.
fn disassembly(image: &Path) -> Vec<(u64, String)> {
    tool("llvm-objdump", &["-d", "--no-show-raw-insn"], image)
        .lines()
        .filter_map(|line| {
            let (address, rest) = line.split_once(':')?;
            let address = u64::from_str_radix(address.trim(), 16).ok()?;
            Some((address, rest.trim().replace('\t', " ")))
        })
        .collect()
}

/// The hexadecimal value of each `key: 0x...` line of `text`, in order.
fn values(text: &str, key: &str) -> Vec<u64> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix(key)?.trim().strip_prefix(':'))
        .filter_map(|value| u64::from_str_radix(value.trim().trim_start_matches("0x"), 16).ok())
        .collect()
}

fn header(image: &Path, key: &str) -> u64 {
    let headers = tool("llvm-readobj", &["--file-headers"], image);
    *values(&headers, key).first().unwrap_or_else(|| panic!("{key} not in headers:\n{headers}"))
}

const MAIN_VIA_IMP_SLOT: &str = "
        .text
        .globl main
        .p2align 2
main:   adrp x16, __imp_imp
        ldr x16, [x16, :lo12:__imp_imp]
        br x16
";

/// Severity: wrong-output (code layout: a missing import thunk).
/// Reference: LLD 23 creates the thunk of every code import whose archive
/// member is loaded and marks it live whenever GC is off (`ImportFile`
/// `thunkLive = live = !doGC`; `/opt:noref`, `/debug` without `/opt:ref`,
/// and the MinGW driver's default), so `.text` ends with `adrp x16; ldr
/// x16, [x16, #slot]; br x16` even when only `__imp_imp` is referenced.
/// Repro: `main` loading `__imp_imp` (no reference to `imp`), `d.lib`
/// from `EXPORTS imp`; `lld-link /entry:main main.obj d.lib /opt:noref`
/// (also `/debug`, and `ld.lld -m arm64pe` without `--gc-sections`):
/// LLD 23 `.text` 0x18 bytes with the thunk at 0x100c; bald 0xc, no thunk.
/// Machine-independent (x64 `jmp *slot(%rip)` likewise).
/// Offender: crates/bald-pe-write-symbols/src/imports.rs `plan` (thunks
/// only for referenced thunk symbols, whatever the GC setting).
#[test]
fn a34_pearm64_03_unreferenced_import_thunks_are_kept_without_gc() {
    if !tools() {
        return;
    }
    let dir = scratch("03");
    let main = assemble(&dir, "main", MAIN_VIA_IMP_SLOT);
    let lib = import_lib(&dir, "d.dll", &["imp"]);
    for (option, out) in [("/opt:noref", "/out:noref.exe"), ("/debug", "/out:debug.exe")] {
        let image = linked(&dir, &["/entry:main", &main, &lib, option, out]);
        let code = disassembly(&image);
        assert_eq!(
            code.iter().filter(|(_, insn)| insn == "br x16").count(),
            2,
            "{option}: LLD 23 keeps imp's thunk after main's own br x16:\n{code:#?}"
        );
    }
}

const DELAY_HELPER: &str = "
        .text
        .globl __delayLoadHelper2
        .p2align 2
__delayLoadHelper2:
        mov x0, #0
        ret
";

/// Severity: wrong-output (code bytes).
/// Reference: LLD 23's ARM64 delay-load code: each `__imp_load_<name>`
/// thunk is `adrp x17, slot; add x17, x17, :lo12:slot; b tailMerge`, and
/// the per-DLL `tailMergeARM64` keeps a frame record:
/// `stp x29, x30, [sp, #-0xe0]!; mov x29, sp; stp x0, x1, [sp, #0x10] ...
/// mov x1, x17; adrp/add x0, descriptor; adrp/add x2, helper; blr x2;
/// mov x16, x0; ... ldp x29, x30, [sp], #0xe0; br x16` (0x74 bytes).
/// Repro: `lld-link /entry:main main.obj helper.obj d.lib /delayload:d.dll`
/// with `main` calling `imp`: bald writes its own resolver (`sub sp, sp,
/// #0xd0; str x30, [sp, #0x48]`, no frame record, `blr x17`, 0x78 bytes)
/// and thunks through x16, so the code and every later `.text` address
/// differ. The x64 counterpart is A34-LLDLINKOPTS-14.
/// Offender: crates/bald-pe-import/src/delay/arm64.rs (`resolver`, `thunk`).
#[test]
fn a34_pearm64_04_arm64_delay_load_code_is_lld_tail_merge() {
    if !tools() {
        return;
    }
    let dir = scratch("04");
    let main = assemble(&dir, "main", ".text\n.globl main\n.p2align 2\nmain: b imp\n");
    let helper = assemble(&dir, "helper", DELAY_HELPER);
    let lib = import_lib(&dir, "d.dll", &["imp"]);
    let image = linked(&dir, &["/entry:main", &main, &helper, &lib, "/delayload:d.dll", "/out:delay.exe"]);
    let code: Vec<String> = disassembly(&image).into_iter().map(|(_, insn)| insn).collect();
    let thunk = code.windows(3).any(|insns| {
        insns[0].starts_with("adrp x17,") && insns[1].starts_with("add x17, x17,") && insns[2].starts_with("b ")
    });
    assert!(thunk, "LLD 23's load thunk addresses the slot through x17:\n{code:#?}");
    let merge = code.iter().position(|insn| insn == "stp x29, x30, [sp, #-0xe0]!").unwrap_or_else(|| {
        panic!("LLD 23's tailMergeARM64 opens with a frame record:\n{code:#?}");
    });
    assert_eq!(code[merge + 1], "mov x29, sp");
    assert!(code[merge..].iter().any(|insn| insn == "mov x1, x17"));
    assert!(code[merge..].iter().any(|insn| insn == "ldp x29, x30, [sp], #0xe0"));
}

/// Severity: wrong-output (layout of loader-visible delay-load tables).
/// Reference: LLD 23 (`DelayLoadContents::create`/`getChunks`) emits each
/// table kind for all DLLs together: `.rdata` gets the directory, then
/// every DLL's name table, then all hint/name entries, then all DLL names
/// (no padding between strings); `.data` gets every module handle, then
/// every DLL's address table. Repro: `/delayload:d.dll /delayload:e.dll`
/// with imports `imp`, `other` (d.dll) and `eimp` (e.dll): LLD 23 d.dll
/// handle 0x3000, e.dll handle 0x3008, d.dll IAT 0x3010; d.dll INT 0x2060,
/// e.dll INT 0x2078. bald lays the tables out per DLL (d.dll handle
/// 0x3000, IAT 0x3008, e.dll handle 0x3020; e.dll INT after d.dll's
/// strings, each DLL name padded to 8). Machine-independent.
/// Offender: crates/bald-pe-import/src/delay.rs `plan`.
#[test]
fn a34_pearm64_05_delay_load_tables_are_grouped_by_kind() {
    if !tools() {
        return;
    }
    let dir = scratch("05");
    let main = assemble(&dir, "main", ".text\n.globl main\n.p2align 2\nmain: bl imp\nbl other\nb eimp\n");
    let helper = assemble(&dir, "helper", DELAY_HELPER);
    let d = import_lib(&dir, "d.dll", &["imp", "other"]);
    let e = import_lib(&dir, "e.dll", &["eimp"]);
    let image = linked(
        &dir,
        &["/entry:main", &main, &helper, &d, &e, "/delayload:d.dll", "/delayload:e.dll", "/out:delay2.exe"],
    );
    let imports = tool("llvm-readobj", &["--coff-imports"], &image);
    let handles = values(&imports, "ModuleHandle");
    let iats = values(&imports, "ImportAddressTable");
    let ints = values(&imports, "ImportNameTable");
    assert_eq!((handles.len(), iats.len(), ints.len()), (2, 2, 2), "{imports}");
    assert_eq!(handles[1], handles[0] + 8, "module handles are adjacent:\n{imports}");
    assert_eq!(iats[0], handles[1] + 8, "address tables follow the handles:\n{imports}");
    assert_eq!(ints[1], ints[0] + 3 * 8, "name tables are adjacent:\n{imports}");
}

const LOAD_CONFIG: &str = "
        .section .rdata,\"dr\"
        .globl _load_config_used
        .p2align 3
_load_config_used:
        .word 0x140, 0
        .short 0, 0
        .word 0, 0, 0
        .xword 0, 0, 0, 0, 0, 0
        .word 0
        .short 0, 0
        .xword 0, __security_cookie, 0, 0
        .xword __guard_check_icall_fptr, __guard_dispatch_icall_fptr
        .xword __guard_fids_table, __guard_fids_count
        .word __guard_flags
        .short 0, 0
        .word 0, 0
        .xword __guard_iat_table, __guard_iat_count
        .xword __guard_longjmp_table, __guard_longjmp_count
        .xword 0, 0, 0, 0, 0, 0
        .word 0, 0
        .xword 0, 0
        .xword __guard_eh_cont_table, __guard_eh_cont_count
        .space 0x140 - (. - _load_config_used)
        .data
        .p2align 3
        .globl __security_cookie
__security_cookie: .xword 0x2B992DDFA232
        .globl __guard_check_icall_fptr
__guard_check_icall_fptr: .xword 0
        .globl __guard_dispatch_icall_fptr
__guard_dispatch_icall_fptr: .xword 0
";

/// Severity: wrong-output (code layout; CFG targets off LLD's alignment).
/// Reference: LLD 23 `createGuardCFTables` raises every chunk of
/// `addressTakenSyms` to 16-byte alignment, and that set includes the
/// entry point, each exported function and address-taken import thunks
/// (`.gfids$y` naming `imp`), not only input sections that `.gfids$y`
/// lists. Repro: a CFG object (`@feat.00` 0x800) with `ent` (`/entry`),
/// `exp1` (`/export`) each in its own `.text$x` section and `.gfids$y`
/// naming the import `imp`; `lld-link /dll /guard:cf /entry:ent
/// /export:exp1 g.obj lc.obj d.lib`: LLD 23 GuardFidTable 0x180001010,
/// 0x180001020, 0x180001030; bald 0x18000100C, 0x180001010, 0x180001014.
/// Not ARM64-only (i386 thunks; x64 thunks are 16-aligned already).
/// Offender: crates/bald-pe-section-placement/src/guard.rs `aligned` (no
/// entry/export roots) and crates/bald-pe-write-prepare/src/synthetics.rs
/// `reserve_import_thunks` (one stride for all thunks).
#[test]
fn a34_pearm64_06_cfg_aligns_entry_exports_and_thunks() {
    if !tools() {
        return;
    }
    let dir = scratch("06");
    let object = assemble(
        &dir,
        "g",
        "
        .def @feat.00; .scl 3; .type 0; .endef
        .globl @feat.00
.set @feat.00, 0x800
        .text
        .p2align 2
        .def body; .scl 3; .type 32; .endef
body:   adr x8, tab
        ret
        .section .text$b,\"xr\"
        .p2align 2
        .globl exp1
        .def exp1; .scl 2; .type 32; .endef
exp1:   ret
        .section .text$c,\"xr\"
        .p2align 2
        .globl ent
        .def ent; .scl 2; .type 32; .endef
ent:    ret
        .data
        .p2align 3
tab:    .xword imp
        .section .gfids$y,\"dr\"
        .symidx imp
",
    );
    let config = assemble(&dir, "lc", LOAD_CONFIG);
    let lib = import_lib(&dir, "d.dll", &["imp"]);
    let image =
        linked(&dir, &["/dll", "/guard:cf", "/entry:ent", "/export:exp1", &object, &config, &lib, "/out:cfg.dll"]);
    let config = tool("llvm-readobj", &["--coff-load-config"], &image);
    let table = config.split("GuardFidTable [").nth(1).and_then(|rest| rest.split(']').next()).expect("fid table");
    let targets: Vec<u64> =
        table.split_whitespace().map(|t| u64::from_str_radix(t.trim_start_matches("0x"), 16).unwrap()).collect();
    assert_eq!(targets.len(), 3, "{config}");
    assert!(targets.iter().all(|target| target % 16 == 0), "LLD 23 aligns every CFG target chunk: {targets:#x?}");
}

/// Severity: wrong-output (layout: Import Directory RVA).
/// Reference: LLD 23's `ImportDirectoryChunk` has alignment 4 (its lookup
/// and address tables 8), so in a DLL whose export directory and import
/// tables share `.rdata` the Import Directory starts at the export data's
/// end rounded to 4. Repro: `lld-link /dll /export:main /export:exp1234=main
/// main.obj d.lib e.lib` (`out.exe`): LLD 23 ExportTable 0x2000+0x51,
/// ImportTableRVA 0x2054, IATRVA 0x20B8; bald 0x2058 and 0x20C0 (the
/// import block is 8-aligned as a whole). Machine-independent.
/// Offender: crates/bald-pe-write-prepare/src/synthetics.rs
/// `add_idata_section` (alignment 8) / bald-pe-import `plan` offsets.
#[test]
fn a34_pearm64_07_import_directory_is_four_byte_aligned() {
    if !tools() {
        return;
    }
    let dir = scratch("07");
    let main = assemble(&dir, "main", ".text\n.globl main\n.p2align 2\nmain: bl imp\nb eimp\n");
    let d = import_lib(&dir, "d.dll", &["imp"]);
    let e = import_lib(&dir, "e.dll", &["eimp"]);
    let mut misplaced = Vec::new();
    for length in 1..=8 {
        let export = format!("/export:{}=main", "x".repeat(length));
        let out = format!("/out:x{length}.dll");
        let image = linked(&dir, &["/dll", "/noentry", "/export:main", &export, &main, &d, &e, &out]);
        let end = header(&image, "ExportTableRVA") + header(&image, "ExportTableSize");
        let import = header(&image, "ImportTableRVA");
        if import != end.next_multiple_of(4) {
            misplaced.push((length, end, import));
        }
    }
    assert!(misplaced.is_empty(), "(export name length, export end, ImportTableRVA): {misplaced:#x?}");
}

/// Severity: wrong-output (code layout: missing range-extension thunk).
/// Reference: once any branch of an output section is out of range, LLD
/// 23's `Writer::createThunks` treats every ARM64 branch within `margin`
/// (100 KiB on the first pass, doubled on each further pass) of its range
/// limit as out of range, so a TBZ/TBNZ (±32 KiB) always goes through a
/// thunk then, and an existing thunk is reused only when it is in range
/// with that margin. Repro: one object, `.text` `main: tbz x0, #1, near;
/// cbz x1, far; ret`, `.text$b` `near: ret`, `.text$c` 0x110000 bytes,
/// `.text$d` `far: ret`; `lld-link /entry:main m.obj`: LLD 23 `tbz` to a
/// thunk at 0x100c (`adrp/add/br` to `near` at 0x1024), `cbz` to a thunk
/// at 0x1018; bald branches straight to `near` at 0x1018 (`.text` 0x110024
/// vs LLD's 0x110030).
/// Offender: crates/bald-pe-range-thunks/src/lib.rs `sites`/`place`
/// (only branches out of range get thunks).
#[test]
fn a34_pearm64_08_range_thunk_pass_uses_lld_margin() {
    if !tools() {
        return;
    }
    let dir = scratch("08");
    let object = assemble(
        &dir,
        "m",
        "
.text
.globl main
.p2align 2
main:
  tbz x0, #1, near
  cbz x1, far
  ret
.section .text$b,\"xr\"
.globl near
.p2align 2
near: ret
.section .text$c,\"xr\"
.p2align 2
  ret
  .space 0x110000
.section .text$d,\"xr\"
.globl far
.p2align 2
far: ret
",
    );
    let image = linked(&dir, &["/entry:main", &object, "/out:m.exe"]);
    let code = disassembly(&image);
    let tbz = &code.iter().find(|(_, insn)| insn.starts_with("tbz ")).expect("tbz").1;
    let target = u64::from_str_radix(tbz.split(", 0x").nth(1).unwrap().split_whitespace().next().unwrap(), 16).unwrap();
    let at = code.iter().find(|(address, _)| *address == target).map(|(_, insn)| insn.as_str());
    assert!(
        at.is_some_and(|insn| insn.starts_with("adrp x16,")),
        "LLD 23 sends the in-range tbz through a thunk; bald's goes to {at:?}:\n{code:#?}"
    );
}

fn ld_lld(dir: &Path, args: &[&str]) -> Output {
    let link = dir.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    Command::new(link).current_dir(dir).env("BALD_CACHE", "0").args(["-m", "arm64pe"]).args(args).output().unwrap()
}

/// Severity: wrong-output (diagnostic text).
/// Reference: LLD 23 (`ld.lld -m arm64pe`, MinGW auto-import) warns
/// "runtime pseudo relocation in ai.o against symbol dat is too narrow
/// (only 32 bits wide); this can fail at runtime depending on memory
/// layout" for an ADDR32/REL32 auto-import; bald's warning stopped after
/// "wide)". Machine-independent (x64 likewise).
/// Repro: `ai.o` `.data` `.word dat` against an import library's `dat`,
/// `ld.lld -m arm64pe ai.o rt.o libd.a`.
/// Offender: crates/bald-pe-image-relocations/src/pseudo_reloc.rs.
#[test]
fn a34_pearm64_09_narrow_pseudo_relocation_warning_is_lld_text() {
    if !tools() {
        return;
    }
    let dir = scratch("09");
    let object = assemble(
        &dir,
        "ai",
        ".text\n.globl mainCRTStartup\n.p2align 2\nmainCRTStartup: ret\n.globl _pei386_runtime_relocator\n\
         _pei386_runtime_relocator: ret\n.data\n.p2align 2\n.word dat\n",
    );
    let lib = import_lib(&dir, "d.dll", &["dat DATA"]);
    let out = ld_lld(&dir, &[&object, &lib, "-o", "ai.exe"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains(
            "runtime pseudo relocation in ai.obj against symbol dat is too narrow (only 32 bits wide); \
             this can fail at runtime depending on memory layout"
        ),
        "{stderr}"
    );
}

/// The image COFF string table: its size field and each `(offset, string)`.
fn string_table(image: &Path) -> (u32, Vec<(u32, String)>) {
    let file = std::fs::read(image).unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
    let header = u32_at(0x3c) as usize + 4;
    let start = u32_at(header + 8) as usize + 18 * u32_at(header + 12) as usize;
    let size = u32_at(start);
    let mut offset = 4;
    let mut strings = Vec::new();
    for text in file[start + 4..start + size as usize].split(|&b| b == 0) {
        if !text.is_empty() {
            strings.push((offset, String::from_utf8_lossy(text).into_owned()));
        }
        offset += text.len() as u32 + 1;
    }
    (size, strings)
}

/// Severity: wrong-output (image string-table layout and size).
/// Reference: LLD 23 builds the image COFF string table (MinGW,
/// `/debug:dwarf`, `/debug:symtab`) with LLVM's `StringTableBuilder`,
/// which merges a name that is a suffix of another into it and orders the
/// strings by reversed name. Repro: `ld.lld -m arm64pe tm.o` with
/// external `abc_longname1`, `c_longname1`, `zzzzzzzzzzz`, `aaaaaaaaaaaaa`
/// and `mainCRTStartup`: LLD 23 string table 59 bytes (`zzzzzzzzzzz`,
/// `mainCRTStartup`, `aaaaaaaaaaaaa`, `abc_longname1`, with `c_longname1`
/// pointing 2 bytes into `abc_longname1`); bald 71 bytes, one string per
/// symbol in symbol order. Machine-independent; A34-LLDLINKOPTS-12 fixed
/// only the section names' place.
/// Offender: crates/bald-pe-coff-symtab/src/lib.rs `append`.
#[test]
fn a34_pearm64_12_image_string_table_merges_tails() {
    if !tools() {
        return;
    }
    let dir = scratch("12");
    let object = assemble(
        &dir,
        "tm",
        ".text\n.p2align 2\n.globl mainCRTStartup\nmainCRTStartup: ret\n.globl abc_longname1\nabc_longname1: ret\n\
         .globl c_longname1\nc_longname1: ret\n.globl zzzzzzzzzzz\nzzzzzzzzzzz: ret\n\
         .globl aaaaaaaaaaaaa\naaaaaaaaaaaaa: ret\n",
    );
    let out = ld_lld(&dir, &[&object, "-o", "tm.exe"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let (size, strings) = string_table(&dir.join("tm.exe"));
    assert_eq!(size, 59, "LLD 23 tail-merges c_longname1 into abc_longname1: {strings:?}");
}

/// Severity: wrong-output (missing diagnostics).
/// Reference: lld-link 23 `inferSubsystem` warns "found main and WinMain;
/// defaulting to /subsystem:console" when an image without /subsystem
/// defines both a console and a GUI `main`, and `findDefaultEntry` warns
/// "found both wmain and main; using latter" (or "found both wWinMain and
/// WinMain; using latter") when it picks the CRT entry. Repro: `ent.obj`
/// defining `main`, `wmain`, `WinMain` and `mainCRTStartup`; `lld-link
/// /nodefaultlib ent.obj`: LLD 23 prints both warnings (and picks
/// `mainCRTStartup`, console); bald picks the same and prints nothing.
/// Machine-independent.
/// Offender: crates/bald-pe-driver-load/src/lib.rs (default-entry
/// inference) / crates/bald-pe-driver-entry/src/lib.rs `infer_subsystem`.
#[test]
fn a34_pearm64_13_ambiguous_mains_warn() {
    if !tools() {
        return;
    }
    let dir = scratch("13");
    let object = assemble(
        &dir,
        "ent",
        ".text\n.p2align 2\n.globl main\nmain: ret\n.globl wmain\nwmain: ret\n.globl WinMain\nWinMain: ret\n\
         .globl mainCRTStartup\nmainCRTStartup: ret\n",
    );
    let link = dir.join("lld-link");
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    let out = Command::new(link)
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args(["/nodefaultlib", &object, "/out:ent.exe"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("found main and WinMain; defaulting to /subsystem:console"), "{stderr}");
    assert!(stderr.contains("found both wmain and main; using latter"), "{stderr}");
}
