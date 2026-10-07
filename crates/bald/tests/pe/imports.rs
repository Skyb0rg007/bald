//! Windows PE/COFF import and extended-relocation tests.

use bald_test_support_pe::pe::{
    P, assert_exit_in_prefix, assert_runs_42, bald, has, hex, pe_data_directory, read_u32, readobj,
    run, run_err, tools,
};
use std::path::PathBuf;
use std::process::Command;

/// GNU dlltool: the cross-prefixed name, or the plain one a native MinGW host
/// (MSYS2) installs. LLVM's dlltool writes short imports, which these avoid.
fn gnu_dlltool() -> Option<&'static str> {
    let names: &[&'static str] = if cfg!(windows) {
        &["x86_64-w64-mingw32-dlltool", "dlltool"]
    } else {
        &["x86_64-w64-mingw32-dlltool"]
    };
    names.iter().copied().find(|tool| {
        Command::new(tool)
            .arg("--version")
            .output()
            .is_ok_and(|output| {
                output.status.success() && String::from_utf8_lossy(&output.stdout).contains("GNU")
            })
    })
}

fn gnu_dlltool_available() -> bool {
    tools() && gnu_dlltool().is_some() && has("lld-link")
}

/// A GNU (traditional, non-short-import) kernel32 import library exporting
/// ExitProcess, built by mingw dlltool.
fn gnu_kernel32_import_lib(t: &P, stem: &str) -> PathBuf {
    let definition = t.path(&format!("{stem}.def"));
    std::fs::write(&definition, "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    let library = t.path(&format!("{stem}.a"));
    run(Command::new(gnu_dlltool().unwrap())
        .arg("-d")
        .arg(&definition)
        .arg("-l")
        .arg(&library));
    library
}

/// GNU dlltool import libraries contain ordinary grouped COFF sections rather
/// than Microsoft's short-import records. Their descriptors, per-DLL ILT/IAT
/// blocks, null descriptor, and optional-header directories all need linker
/// participation; copying the selected members verbatim is insufficient.
#[test]
fn traditional_mingw_import_library_builds_a_loadable_table() {
    if !gnu_dlltool_available() {
        eprintln!("skipping: GNU dlltool, LLVM tools, or lld-link unavailable");
        return;
    }
    let t = P::new();
    let library = gnu_kernel32_import_lib(&t, "traditional");
    let object = t.cc(
        "traditional.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\nvoid mainCRTStartup(void){ ExitProcess(42); }\n",
    );
    let bald = t.link_bald("traditional.exe", "mainCRTStartup", &[&object, &library]);
    let lld = t.link_lld(
        "traditional_lld.exe",
        "mainCRTStartup",
        &[&object, &library],
    );

    assert_eq!(pe_data_directory(&bald, 1).1, pe_data_directory(&lld, 1).1);
    assert_eq!(
        pe_data_directory(&bald, 12).1,
        pe_data_directory(&lld, 12).1
    );
    assert_ne!(pe_data_directory(&bald, 1).0, 0);
    assert_ne!(pe_data_directory(&bald, 12).0, 0);
    let imports = readobj(&["--coff-imports"], &bald);
    assert!(
        imports.contains("kernel32.dll") && imports.contains("ExitProcess"),
        "{imports}"
    );
    assert_runs_42(&bald);
}

/// A link may consume ordinary GNU import members and Microsoft's compact
/// short-import records at the same time. PE has only one import-directory
/// entry, so both forms must share a descriptor terminator and form one
/// contiguous IAT range rather than becoming two independent tables.
#[test]
fn traditional_and_short_import_libraries_share_one_table() {
    if !gnu_dlltool_available() {
        eprintln!("skipping: GNU dlltool, LLVM tools, or lld-link unavailable");
        return;
    }
    let t = P::new();
    let traditional = gnu_kernel32_import_lib(&t, "kernel32-traditional");
    let Some(short) = t.import_lib("user32", &["GetSystemMetrics"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let object = t.cc(
        "mixed_imports.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
         __declspec(dllimport) int __stdcall GetSystemMetrics(int);\n\
         void mainCRTStartup(void){ ExitProcess(GetSystemMetrics(0) > 0 ? 42 : 41); }\n",
    );

    let bald = t.link_bald(
        "mixed_imports.exe",
        "mainCRTStartup",
        &[&object, &traditional, &short],
    );
    let lld = t.link_lld(
        "mixed_imports_lld.exe",
        "mainCRTStartup",
        &[&object, &traditional, &short],
    );

    assert_eq!(pe_data_directory(&bald, 1).1, 60);
    assert_eq!(pe_data_directory(&bald, 1).1, pe_data_directory(&lld, 1).1);
    assert_eq!(
        pe_data_directory(&bald, 12).1,
        pe_data_directory(&lld, 12).1
    );
    let imports = readobj(&["--coff-imports"], &bald);
    assert!(
        imports.contains("kernel32.dll")
            && imports.contains("ExitProcess")
            && imports.contains("user32.dll")
            && imports.contains("GetSystemMetrics"),
        "{imports}"
    );
    assert_runs_42(&bald);
}

/// A program that calls an imported Windows API function links against an
/// import library: bald must synthesize the import directory / IAT and point
/// the `__imp_` reference at the right IAT slot. Verified against lld-link.
#[test]
fn imports_from_a_dll_build_an_import_table() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let Some(lib) = t.import_lib("kernel32", &["ExitProcess", "GetStdHandle"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    // __declspec(dllimport) → a direct `call [__imp_ExitProcess]` (IAT slot).
    let o = t.cc(
        "a.c",
        r"
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
void mainCRTStartup(void){ ExitProcess(42); }
",
    );
    let exe = t.link_bald("a.exe", "mainCRTStartup", &[&o, &lib]);

    // The import directory names kernel32.dll / ExitProcess.
    let imp = readobj(&["--coff-imports"], &exe);
    assert!(imp.contains("kernel32.dll"), "no kernel32 import:\n{imp}");
    assert!(
        imp.contains("ExitProcess"),
        "ExitProcess not imported:\n{imp}"
    );

    // The IAT data directory must be non-empty and the call must jump through
    // the slot the import directory advertises.
    let iat_rva = imp
        .lines()
        .find_map(|l| l.trim().strip_prefix("ImportAddressTableRVA:"))
        .map(hex)
        .expect("no ImportAddressTableRVA");
    let dis = run(Command::new("llvm-objdump")
        .args(["-d", "--section=.text"])
        .arg(&exe));
    let base = 0x1_4000_0000u64;
    assert!(
        dis.contains(&format!("{:x}", base + iat_rva)),
        "no indirect jump/call through the IAT slot {:#x}:\n{dis}",
        base + iat_rva
    );

    // Differential: lld-link produces the same import for the same inputs.
    if has("lld-link") {
        let lld = t.link_lld("a_lld.exe", "mainCRTStartup", &[&o, &lib]);
        let limp = readobj(&["--coff-imports"], &lld);
        assert!(limp.contains("ExitProcess"), "lld import differs");
    }
}

/// COFF uses a synthetic first relocation to extend the 16-bit section count.
/// It is metadata rather than a real relocation and malformed counts must fail
/// during parsing instead of truncating, over-allocating, or indexing past EOF.
#[test]
fn extended_coff_relocation_counts_are_supported_and_validated() {
    if !tools() || !has("lld-link") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "extended_relocations.s",
        r"
.data
.globl target
target:
.quad 0x1234
.globl pointers
pointers:
.rept 65535
.quad target
.endr
.text
.globl mainCRTStartup
mainCRTStartup:
movq pointers(%rip), %rax
movl (%rax), %eax
retq
",
    );
    let bytes = std::fs::read(&object).unwrap();
    let section_count = u16::from_le_bytes(bytes[2..4].try_into().unwrap()) as usize;
    let section_base = 20 + u16::from_le_bytes(bytes[16..18].try_into().unwrap()) as usize;
    let data_header = (0..section_count)
        .map(|index| section_base + index * 40)
        .find(|&offset| &bytes[offset..offset + 5] == b".data")
        .expect(".data section header");
    let relocation_pointer = read_u32(&bytes, data_header + 24) as usize;
    let relocation_count = u16::from_le_bytes(
        bytes[data_header + 32..data_header + 34]
            .try_into()
            .unwrap(),
    );
    let characteristics = read_u32(&bytes, data_header + 36);
    assert_eq!(relocation_count, u16::MAX);
    assert_ne!(characteristics & 0x0100_0000, 0);
    // The sentinel includes itself: 65,535 real entries plus one count entry.
    assert_eq!(read_u32(&bytes, relocation_pointer), 65_536);

    let bald_image = t.link_bald("extended_relocations.exe", "mainCRTStartup", &[&object]);
    let lld = t.link_lld("extended_relocations_lld.exe", "mainCRTStartup", &[&object]);
    let prefix = t.path("wineprefix-extended-relocations");
    let expected_status = if cfg!(windows) { 0x1234 } else { 0x34 };
    for image in [&bald_image, &lld] {
        assert_exit_in_prefix(image, &prefix, expected_status);
    }

    let rejects = |name: &str, malformed: Vec<u8>, expected: &str| {
        let input = t.path(&format!("{name}.obj"));
        std::fs::write(&input, malformed).unwrap();
        let error = run_err(bald("mainCRTStartup", &t.path(&format!("{name}.exe"))).arg(input));
        assert!(error.contains(expected), "{error}");
    };
    let mut wrong_header_count = bytes.clone();
    wrong_header_count[data_header + 32..data_header + 34]
        .copy_from_slice(&(u16::MAX - 1).to_le_bytes());
    rejects(
        "extended_wrong_header_count",
        wrong_header_count,
        "not 0xffff",
    );
    let mut too_few = bytes.clone();
    too_few[relocation_pointer..relocation_pointer + 4]
        .copy_from_slice(&(u16::MAX as u32).to_le_bytes());
    rejects("extended_too_few", too_few, "fewer than 0xffff");
    let mut beyond_file = bytes;
    beyond_file[relocation_pointer..relocation_pointer + 4]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    rejects("extended_beyond_file", beyond_file, "past the");
}
