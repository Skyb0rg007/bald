//! Windows PE/COFF option and debug-information tests.

use bald_test_support::pe::*;
use std::{path::Path, process::Command};

/// PE links must populate the shared profiler, including when --stats is off.
#[test]
fn pe_time_trace_contains_link_phases() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("trace.c", "int entry(void){return 0;}\n");
    let trace = t.path("trace.json");
    let output = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "entry", "--time-trace-granularity=0"])
        .arg(format!("--time-trace={}", trace.display()))
        .arg("-o")
        .arg(t.path("trace.exe"))
        .arg(object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let text = std::fs::read_to_string(trace).unwrap();
    let mut previous = 0;
    for phase in [
        "pe-init",
        "pe-inputs",
        "pe-load",
        "pe-parse",
        "pe-link",
        "pe-write",
        "pe-cleanup",
    ] {
        let position = text.find(&format!("\"name\":\"{phase}\"")).expect(&text);
        assert!(position > previous, "out-of-order phase {phase}: {text}");
        previous = position;
    }
}

/// `--subsystem windows` selects the GUI subsystem; the default is console.
#[test]
fn subsystem_selection() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let o = t.cc("s.c", "int entry(void){ return 0; }\n");
    let con = t.link_bald("con.exe", "entry", &[&o]);
    assert!(
        header_field(&con, "Subsystem").contains("CUI"),
        "default should be console"
    );

    let gui = t.path("gui.exe");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "entry", "--subsystem", "windows", "-o"])
        .arg(&gui)
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        header_field(&gui, "Subsystem").contains("GUI"),
        "--subsystem windows should be GUI"
    );
}

/// GNU PE controls must populate the optional header and drive layout, not be
/// accepted as compatibility no-ops.
#[test]
fn optional_header_controls_reach_pe_image() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let o = t.cc("hdr.c", "int entry(void){ return 0; }\n");
    let exe = t.path("hdr.exe");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "-e",
            "entry",
            "--subsystem=windows:7.5",
            "--stack=0x300000,0x8000",
            "--heap=0x400000,0x9000",
            "--file-alignment=1024",
            "--section-alignment=8192",
            "--major-os-version=10",
            "--minor-os-version=2",
            "--major-image-version=3",
            "--minor-image-version=4",
            "-o",
        ])
        .arg(&exe)
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for (field, expected) in [
        ("SectionAlignment", "8192"),
        ("FileAlignment", "1024"),
        ("MajorOperatingSystemVersion", "10"),
        ("MinorOperatingSystemVersion", "2"),
        ("MajorImageVersion", "3"),
        ("MinorImageVersion", "4"),
        ("MajorSubsystemVersion", "7"),
        ("MinorSubsystemVersion", "5"),
        ("SizeOfStackReserve", "3145728"),
        ("SizeOfStackCommit", "32768"),
        ("SizeOfHeapReserve", "4194304"),
        ("SizeOfHeapCommit", "36864"),
    ] {
        assert_eq!(header_field(&exe, field), expected, "wrong {field}");
    }
    assert!(header_field(&exe, "Subsystem").contains("GUI"));
}

#[test]
fn pdb_and_codeview_identity_match() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let o = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "debug.c",
        "int helper(int x){return x+1;} int entry(void){return helper(8);}\n",
        &["-g"],
    );
    let exe = t.path("debug.exe");
    let pdb = t.path("debug.pdb");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "entry", "--pdb"])
        .arg(&pdb)
        .args(["-o"])
        .arg(&exe)
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let debug = Command::new("llvm-readobj")
        .arg("--coff-debug-directory")
        .arg(&exe)
        .output()
        .unwrap();
    let debug = String::from_utf8_lossy(&debug.stdout);
    assert!(debug.contains("Type: CodeView"), "{debug}");
    assert!(debug.contains(&pdb.display().to_string()), "{debug}");

    // Compare the exact 16 GUID bytes in RSDS with PDB stream 1. This avoids
    // textual GUID endianness conventions hiding an identity mismatch.
    let image = std::fs::read(&exe).unwrap();
    let rsds = image.windows(4).position(|w| w == b"RSDS").unwrap();
    let pdb_bytes = std::fs::read(&pdb).unwrap();
    let info = pdb_stream(&pdb_bytes, 1);
    assert_eq!(&image[rsds + 4..rsds + 20], &info[12..28]);
    assert!(pdb_bytes.starts_with(b"Microsoft C/C++ MSF 7.00"));

    if Command::new("llvm-pdbutil")
        .arg("--version")
        .output()
        .is_ok()
    {
        let summary = Command::new("llvm-pdbutil")
            .args(["dump", "-summary", "-modules", "-files", "-symbols", "-l"])
            .arg(&pdb)
            .output()
            .unwrap();
        assert!(
            summary.status.success(),
            "llvm-pdbutil: {}",
            String::from_utf8_lossy(&summary.stderr)
        );
        let summary = String::from_utf8_lossy(&summary.stdout);
        assert!(summary.contains("Age: 1") && summary.contains("Has Debug Info: true"));
        assert!(summary.contains("debug.c"), "{summary}");
        assert!(
            summary.contains("S_PUB32") && summary.contains("helper"),
            "{summary}"
        );
        assert!(summary.contains("line/addr entries"), "{summary}");
    }
}

#[test]
fn mingw_export_side_outputs_are_reusable() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let dll_obj = t.cc(
        "provider.c",
        "int exported_data=40; int exported_func(int x){return x+2;}\n",
    );
    let dll = t.path("provider.dll");
    let implib = t.path("provider.lib");
    let def = t.path("provider.def");
    let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--dll", "--export-all-symbols", "--out-implib"])
        .arg(&implib)
        .arg("--output-def")
        .arg(&def)
        .args(["-o"])
        .arg(&dll)
        .arg(&dll_obj)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "bald DLL: {}",
        String::from_utf8_lossy(&linked.stderr)
    );

    let exports = Command::new("llvm-readobj")
        .arg("--coff-exports")
        .arg(&dll)
        .output()
        .unwrap();
    let exports = String::from_utf8_lossy(&exports.stdout);
    assert!(
        exports.contains("exported_func") && exports.contains("exported_data"),
        "{exports}"
    );
    let definition = std::fs::read_to_string(&def).unwrap();
    assert!(definition.contains("exported_func"), "{definition}");
    assert!(
        definition
            .lines()
            .any(|line| line.contains("exported_data") && line.contains("DATA"))
    );

    // Consume the generated archive in another bald link. This covers both
    // its linker index (__imp_ names) and its short-import records.
    let Some(kernel32) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let client = t.cc(
        "client.c",
        "__declspec(dllimport) int exported_func(int);\n\
         __declspec(dllimport) extern int exported_data;\n\
         __declspec(dllimport) __declspec(noreturn) void ExitProcess(unsigned);\n\
         void mainCRTStartup(void){ExitProcess(exported_func(exported_data));}\n",
    );
    let exe = t.link_bald(
        "client.exe",
        "mainCRTStartup",
        &[&client, &implib, &kernel32],
    );
    let imports = Command::new("llvm-readobj")
        .arg("--coff-imports")
        .arg(&exe)
        .output()
        .unwrap();
    let imports = String::from_utf8_lossy(&imports.stdout);
    assert!(
        imports.contains("provider.dll")
            && imports.contains("exported_func")
            && imports.contains("exported_data"),
        "{imports}"
    );
    if Command::new("lld-link").arg("--version").output().is_ok() {
        let lld_exe = t.path("client-lld.exe");
        let output = Command::new("lld-link")
            .arg("/nodefaultlib")
            .arg("/subsystem:console")
            .arg("/entry:mainCRTStartup")
            .arg(format!("/out:{}", lld_exe.display()))
            .args([&client, &implib, &kernel32])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "lld-link could not consume bald's import library: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let imports = Command::new("llvm-readobj")
            .arg("--coff-imports")
            .arg(&lld_exe)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&imports.stdout).contains("provider.dll"));
    }
    if let Some(mut command) = pe_command(&exe) {
        let status = command.status().unwrap();
        assert_eq!(status.code(), Some(42));
    }
}

#[test]
fn pe_large_address_aware_can_be_disabled() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("laa.c", "int entry(void){return 0;}\n");
    let normal = t.link_bald("normal.exe", "entry", &[&object]);
    let disabled = t.path("disabled.exe");
    let output = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "--disable-large-address-aware",
            "-e",
            "entry",
            "-o",
        ])
        .arg(&disabled)
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let headers = |path: &Path| {
        let output = Command::new("llvm-readobj")
            .arg("--file-headers")
            .arg(path)
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    assert!(headers(&normal).contains("IMAGE_FILE_LARGE_ADDRESS_AWARE"));
    assert!(!headers(&disabled).contains("IMAGE_FILE_LARGE_ADDRESS_AWARE"));
}

/// `--image-base` is shared with ELF's `-Ttext-segment` plumbing, but on a
/// PE link it must reach both the optional header and absolute relocations.
#[test]
fn explicit_image_base_reaches_pe_header() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let o = t.cc("base.c", "int entry(void){ return 0; }\n");
    let exe = t.path("base.exe");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--no-fork",
            "-e",
            "entry",
            "--image-base",
            "0x180000000",
            "-o",
        ])
        .arg(&exe)
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(header_field(&exe, "ImageBase"), "0x180000000");
}
