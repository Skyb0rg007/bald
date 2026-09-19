//! Windows PE/COFF import and extended-relocation tests.

use bald_test_support_pe::pe::*;
use std::process::Command;

/// GNU dlltool import libraries contain ordinary grouped COFF sections rather
/// than Microsoft's short-import records. Their descriptors, per-DLL ILT/IAT
/// blocks, null descriptor, and optional-header directories all need linker
/// participation; copying the selected members verbatim is insufficient.
#[test]
fn traditional_mingw_import_library_builds_a_loadable_table() {
    if !tools()
        || Command::new("x86_64-w64-mingw32-dlltool")
            .arg("--version")
            .output()
            .is_err()
        || Command::new("lld-link").arg("--version").output().is_err()
    {
        eprintln!("skipping: GNU dlltool, LLVM tools, or lld-link unavailable");
        return;
    }
    let t = P::new();
    let definition = t.path("traditional.def");
    std::fs::write(&definition, "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    let library = t.path("traditional.a");
    let made = Command::new("x86_64-w64-mingw32-dlltool")
        .args(["-d"])
        .arg(&definition)
        .arg("-l")
        .arg(&library)
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "dlltool: {}",
        String::from_utf8_lossy(&made.stderr)
    );
    let object = t.cc(
        "traditional.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\nvoid mainCRTStartup(void){ ExitProcess(42); }\n",
    );
    let bald = t.link_bald("traditional.exe", "mainCRTStartup", &[&object, &library]);
    let lld = t.path("traditional_lld.exe");
    let linked = Command::new("lld-link")
        .args([
            "/entry:mainCRTStartup",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!("/out:{}", lld.display()))
        .args([&object, &library])
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );

    assert_eq!(pe_data_directory(&bald, 1).1, pe_data_directory(&lld, 1).1);
    assert_eq!(
        pe_data_directory(&bald, 12).1,
        pe_data_directory(&lld, 12).1
    );
    assert_ne!(pe_data_directory(&bald, 1).0, 0);
    assert_ne!(pe_data_directory(&bald, 12).0, 0);
    let imports = Command::new("llvm-readobj")
        .arg("--coff-imports")
        .arg(&bald)
        .output()
        .unwrap();
    let imports = String::from_utf8_lossy(&imports.stdout);
    assert!(
        imports.contains("kernel32.dll") && imports.contains("ExitProcess"),
        "{imports}"
    );
    if let Some(mut command) = pe_command(&bald) {
        let run = command.output().unwrap();
        assert_eq!(run.status.code(), Some(42));
    }
}

/// A link may consume ordinary GNU import members and Microsoft's compact
/// short-import records at the same time. PE has only one import-directory
/// entry, so both forms must share a descriptor terminator and form one
/// contiguous IAT range rather than becoming two independent tables.
#[test]
fn traditional_and_short_import_libraries_share_one_table() {
    if !tools()
        || Command::new("x86_64-w64-mingw32-dlltool")
            .arg("--version")
            .output()
            .is_err()
        || Command::new("lld-link").arg("--version").output().is_err()
    {
        eprintln!("skipping: GNU dlltool, LLVM tools, or lld-link unavailable");
        return;
    }
    let t = P::new();

    let definition = t.path("kernel32-traditional.def");
    std::fs::write(&definition, "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    let traditional = t.path("kernel32-traditional.a");
    let made = Command::new("x86_64-w64-mingw32-dlltool")
        .args(["-d"])
        .arg(&definition)
        .arg("-l")
        .arg(&traditional)
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "dlltool: {}",
        String::from_utf8_lossy(&made.stderr)
    );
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
    let lld = t.path("mixed_imports_lld.exe");
    let linked = Command::new("lld-link")
        .args([
            "/entry:mainCRTStartup",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!("/out:{}", lld.display()))
        .args([&object, &traditional, &short])
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );

    assert_eq!(pe_data_directory(&bald, 1).1, 60);
    assert_eq!(pe_data_directory(&bald, 1).1, pe_data_directory(&lld, 1).1);
    assert_eq!(
        pe_data_directory(&bald, 12).1,
        pe_data_directory(&lld, 12).1
    );
    let imports = Command::new("llvm-readobj")
        .arg("--coff-imports")
        .arg(&bald)
        .output()
        .unwrap();
    assert!(imports.status.success());
    let imports = String::from_utf8_lossy(&imports.stdout);
    assert!(
        imports.contains("kernel32.dll")
            && imports.contains("ExitProcess")
            && imports.contains("user32.dll")
            && imports.contains("GetSystemMetrics"),
        "{imports}"
    );
    if let Some(mut command) = pe_command(&bald) {
        let run = command.output().unwrap();
        assert_eq!(run.status.code(), Some(42));
    }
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
        r#"
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
void mainCRTStartup(void){ ExitProcess(42); }
"#,
    );
    let exe = t.link_bald("a.exe", "mainCRTStartup", &[&o, &lib]);

    // The import directory names kernel32.dll / ExitProcess.
    let imp = Command::new("llvm-readobj")
        .args(["--coff-imports"])
        .arg(&exe)
        .output()
        .unwrap();
    let imp = String::from_utf8_lossy(&imp.stdout);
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
        .and_then(|v| u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok())
        .expect("no ImportAddressTableRVA");
    let dis = Command::new("llvm-objdump")
        .args(["-d", "--section=.text"])
        .arg(&exe)
        .output()
        .unwrap();
    let dis = String::from_utf8_lossy(&dis.stdout);
    let base = 0x1_4000_0000u64;
    assert!(
        dis.contains(&format!("{:x}", base + iat_rva)),
        "no indirect jump/call through the IAT slot {:#x}:\n{dis}",
        base + iat_rva
    );

    // Differential: lld-link produces the same import for the same inputs.
    if Command::new("lld-link").arg("--version").output().is_ok() {
        let lld = t.path("a_lld.exe");
        let out = Command::new("lld-link")
            .arg("/entry:mainCRTStartup")
            .arg("/subsystem:console")
            .arg("/nodefaultlib")
            .arg(format!("/out:{}", lld.display()))
            .arg(&o)
            .arg(&lib)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "lld-link: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let limp = Command::new("llvm-readobj")
            .args(["--coff-imports"])
            .arg(&lld)
            .output()
            .unwrap();
        let limp = String::from_utf8_lossy(&limp.stdout);
        assert!(limp.contains("ExitProcess"), "lld import differs");
    }
}

/// COFF uses a synthetic first relocation to extend the 16-bit section count.
/// It is metadata rather than a real relocation and malformed counts must fail
/// during parsing instead of truncating, over-allocating, or indexing past EOF.
#[test]
fn extended_coff_relocation_counts_are_supported_and_validated() {
    if !tools() || Command::new("lld-link").arg("--version").output().is_err() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "extended_relocations.s",
        r#"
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
"#,
    );
    let bytes = std::fs::read(&object).unwrap();
    let section_count = u16::from_le_bytes(bytes[2..4].try_into().unwrap()) as usize;
    let section_base = 20 + u16::from_le_bytes(bytes[16..18].try_into().unwrap()) as usize;
    let data_header = (0..section_count)
        .map(|index| section_base + index * 40)
        .find(|&offset| &bytes[offset..offset + 5] == b".data")
        .expect(".data section header");
    let relocation_pointer = u32::from_le_bytes(
        bytes[data_header + 24..data_header + 28]
            .try_into()
            .unwrap(),
    ) as usize;
    let relocation_count = u16::from_le_bytes(
        bytes[data_header + 32..data_header + 34]
            .try_into()
            .unwrap(),
    );
    let characteristics = u32::from_le_bytes(
        bytes[data_header + 36..data_header + 40]
            .try_into()
            .unwrap(),
    );
    assert_eq!(relocation_count, u16::MAX);
    assert_ne!(characteristics & 0x0100_0000, 0);
    // The sentinel includes itself: 65,535 real entries plus one count entry.
    assert_eq!(
        u32::from_le_bytes(
            bytes[relocation_pointer..relocation_pointer + 4]
                .try_into()
                .unwrap()
        ),
        65_536
    );

    let bald = t.link_bald("extended_relocations.exe", "mainCRTStartup", &[&object]);
    let lld = t.path("extended_relocations_lld.exe");
    let linked = Command::new("lld-link")
        .args([
            "/entry:mainCRTStartup",
            "/subsystem:console",
            "/nodefaultlib",
        ])
        .arg(format!("/out:{}", lld.display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "lld-link: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let prefix = t.path("wineprefix-extended-relocations");
    let expected_status = if cfg!(windows) { 0x1234 } else { 0x34 };
    for image in [&bald, &lld] {
        if let Some(mut command) = pe_command(image) {
            let ran = command
                .env("WINEPREFIX", &prefix)
                .env("WINEARCH", "win64")
                .output()
                .unwrap();
            assert_eq!(
                ran.status.code(),
                Some(expected_status),
                "{}",
                image.display()
            );
        }
    }

    let rejects = |name: &str, malformed: Vec<u8>, expected: &str| {
        let input = t.path(&format!("{name}.obj"));
        std::fs::write(&input, malformed).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-e", "mainCRTStartup", "-o"])
            .arg(t.path(&format!("{name}.exe")))
            .arg(input)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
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
