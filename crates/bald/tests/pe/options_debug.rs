//! Windows PE/COFF option and debug-information tests.

mod auto_import;
mod lto;

use bald_test_support_pe::pe::*;
use std::{path::Path, process::Command};

/// Handwritten MSVC PCH records exercise the actual format on every host:
/// clang-cl's /Yc does not emit LF_PRECOMP/LF_ENDPRECOMP.
#[test]
fn precompiled_codeview_types_match_lld() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let provider = t.cc(
        "pch.s",
        r#"
        .text
        .globl pch_anchor
    pch_anchor:
        ret
        .section .debug$P,"dr"
        .long 4
        .short 10, 0x1001
        .long 0x74
        .short 1
        .byte 0xf2, 0xf1
        .short 6, 0x0014
        .long 42
        .short 10, 0x1002
        .long 0x1000, 0x1000c
    "#,
    );
    let consumer_source = r#"
        .text
        .globl entry
    entry:
        mov $42, %eax
        ret
        .section .debug$T,"dr"
        .long 4
        .short precomp_end-precomp
    precomp:
        .short 0x1509
        .long 0x1000, 1, 42
        .asciz "C:\\old\\pch.obj"
        .p2align 2, 0xf1
    precomp_end:
        .short 10, 0x1002
        .long 0x1000, 0x1000c
        .section .debug$S,"dr"
        .long 4, 0xf1, symbols_end-symbols
    symbols:
        .short udt_end-udt
    udt:
        .short 0x1108
        .long 0x1001
        .asciz "PchPointer"
        .p2align 2, 0
    udt_end:
    symbols_end:
    "#;
    let consumer = t.cc("consumer.s", consumer_source);
    let mut dumps = Vec::new();
    for linker in [env!("CARGO_BIN_EXE_bald"), "lld-link"] {
        let stem = if linker == "lld-link" { "lld" } else { "bald" };
        let pdb = t.path(&format!("{stem}.pdb"));
        let mut command = Command::new(linker);
        if stem == "bald" {
            command.args(["--no-fork", "/incremental", "--stats"]);
        }
        command
            .args([
                "/entry:entry",
                "/nodefaultlib",
                "/subsystem:console",
                "/debug:full",
            ])
            .arg(format!("/out:{}", t.path(&format!("{stem}.exe")).display()))
            .arg(format!("/pdb:{}", pdb.display()))
            .arg(&consumer)
            .arg(&provider);
        let output = command.output().unwrap();
        assert!(output.status.success(), "{stem}: {output:?}");
        let dump = Command::new("llvm-pdbutil")
            .args(["dump", "-types", "-ids", "-symbols", "-globals"])
            .arg(&pdb)
            .output()
            .unwrap();
        assert!(dump.status.success(), "{dump:?}");
        let text = String::from_utf8(dump.stdout).unwrap();
        for expected in ["LF_MODIFIER", "LF_POINTER", "PchPointer", "0x1001"] {
            assert!(text.contains(expected), "missing {expected}: {text}");
        }
        assert!(
            !text.contains("LF_ENDPRECOMP") && !text.contains("LF_PRECOMP"),
            "{text}"
        );
        dumps.push(text);
        if stem == "bald" {
            let warm = command.output().unwrap();
            assert!(warm.status.success(), "{warm:?}");
            assert!(
                String::from_utf8_lossy(&warm.stderr).contains("null-link"),
                "{warm:?}"
            );
            // Editing the shared prefix must invalidate every consumer map.
            let source = std::fs::read_to_string(t.path("pch.s")).unwrap();
            t.cc("pch.s", &source.replace(".long 0x74", ".long 0x75"));
            let changed = command.output().unwrap();
            assert!(changed.status.success(), "{changed:?}");
            assert!(!String::from_utf8_lossy(&changed.stderr).contains("null-link"));
            let changed_types = Command::new("llvm-pdbutil")
                .args(["dump", "-types"])
                .arg(&pdb)
                .output()
                .unwrap();
            assert!(changed_types.status.success(), "{changed_types:?}");
            assert!(
                String::from_utf8_lossy(&changed_types.stdout).contains("0x0075"),
                "{changed_types:?}"
            );
            t.cc(
                "consumer.s",
                &consumer_source.replace("0x1000, 1, 42", "0x1000, 2, 42"),
            );
            let mismatch = command.output().unwrap();
            assert!(!mismatch.status.success(), "{mismatch:?}");
            assert!(
                String::from_utf8_lossy(&mismatch.stderr).contains("PCH type count mismatch"),
                "{mismatch:?}"
            );
            t.cc("consumer.s", consumer_source);
            t.cc("pch.s", &source);
        }
    }
    for kind in ["LF_MODIFIER", "LF_POINTER"] {
        assert_eq!(dumps[0].matches(kind).count(), 1);
        assert_eq!(
            dumps[0].matches(kind).count(),
            dumps[1].matches(kind).count()
        );
    }
    let type_dump = |text: &str| {
        text.split("Types (IPI Stream)")
            .next()
            .unwrap()
            .trim()
            .to_owned()
    };
    assert_eq!(type_dump(&dumps[0]), type_dump(&dumps[1]));
}

/// The native compiler complements the portable record fixture with real PCHs.
#[cfg(windows)]
#[test]
fn msvc_precompiled_types_survive_archive_relocation() {
    let t = P::new();
    std::fs::write(t.path("pch.h"), "struct PchValue { int number; };\n").unwrap();
    std::fs::write(
        t.path("pch.cpp"),
        "#include \"pch.h\"\nextern \"C\" int helper(PchValue* p){return p->number+1;}\n",
    )
    .unwrap();
    std::fs::write(t.path("consumer.cpp"), "#include \"pch.h\"\nextern \"C\" int helper(PchValue*);\nextern \"C\" int entry(){PchValue local={41};return helper(&local);}\n").unwrap();
    for (stem, mode) in [("pch", "/Ycpch.h"), ("consumer", "/Yupch.h")] {
        let output = Command::new("cl.exe")
            .current_dir(t.dir.path())
            .args([
                "/nologo",
                "/c",
                "/Z7",
                "/Od",
                "/GS-",
                "/GR-",
                "/Fppch.pch",
                mode,
            ])
            .arg(format!("/Fo{stem}.obj"))
            .arg(format!("{stem}.cpp"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    let records = Command::new("llvm-readobj")
        .arg("--codeview")
        .arg(t.path("consumer.obj"))
        .output()
        .unwrap();
    assert!(records.status.success(), "{records:?}");
    assert!(
        String::from_utf8_lossy(&records.stdout).contains("LF_PRECOMP"),
        "{records:?}"
    );
    let archive = t.path("relocated.lib");
    let output = Command::new("llvm-lib")
        .arg(format!("/out:{}", archive.display()))
        .arg(t.path("pch.obj"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    std::fs::remove_file(t.path("pch.obj")).unwrap();
    std::fs::remove_file(t.path("pch.pch")).unwrap();
    let image = t.path("pch.exe");
    let pdb = t.path("pch.pdb");
    let output = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "/entry:entry", "/nodefaultlib", "/debug:full"])
        .arg(format!("/out:{}", image.display()))
        .arg(format!("/pdb:{}", pdb.display()))
        .arg(t.path("consumer.obj"))
        .arg(archive)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(Command::new(image).status().unwrap().code(), Some(42));
    let dump = Command::new("llvm-pdbutil")
        .args(["dump", "-types", "-symbols"])
        .arg(pdb)
        .output()
        .unwrap();
    assert!(dump.status.success(), "{dump:?}");
    let text = String::from_utf8_lossy(&dump.stdout);
    for name in ["PchValue", "helper", "local"] {
        assert!(text.contains(name), "missing {name}: {text}");
    }
    assert!(!text.contains("<unknown UDT>"), "{text}");
}

/// MSVC /Zi objects use independently numbered TPI/IPI streams in a shared
/// compiler PDB. Relocation beside an archive must work after its build path
/// disappears, including objects compiled at earlier ages of that same PDB.
#[cfg(windows)]
#[test]
fn msvc_type_server_pdb_survives_archive_relocation() {
    if Command::new("cl.exe").output().is_err() {
        eprintln!("skipping: MSVC compiler unavailable");
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("shared.h"),
        "struct ServerValue { int number; };\nextern int helper(ServerValue*);\n",
    )
    .unwrap();
    let first = "#include \"shared.h\"\nextern \"C\" int entry(){ServerValue local={41};return helper(&local);}\n";
    let second = "#include \"shared.h\"\n__declspec(noinline) int helper(ServerValue* value){volatile int increment=1;return value->number+increment;}\n";
    let compiler_pdb = t.path("compiler.pdb");
    let mut objects = Vec::new();
    for (name, source) in [("first", first), ("second", second)] {
        let cpp = t.path(&format!("{name}.cpp"));
        let obj = t.path(&format!("{name}.obj"));
        std::fs::write(&cpp, source).unwrap();
        let compiled = Command::new("cl.exe")
            .args(["/nologo", "/c", "/Zi", "/Od", "/GS-", "/GR-"])
            .arg(format!("/Fd{}", compiler_pdb.display()))
            .arg(format!("/Fo{}", obj.display()))
            .arg(cpp)
            .output()
            .unwrap();
        assert!(compiled.status.success(), "{compiled:?}");
        objects.push(obj);
    }
    let relocated = t.path("relocated");
    std::fs::create_dir(&relocated).unwrap();
    std::fs::rename(&compiler_pdb, relocated.join("compiler.pdb")).unwrap();
    let archive = relocated.join("input.lib");
    let archived = Command::new("llvm-lib")
        .arg(format!("/out:{}", archive.display()))
        .args(&objects)
        .output()
        .unwrap();
    assert!(archived.status.success(), "{archived:?}");
    let image = t.path("typeserver.exe");
    let pdb = t.path("typeserver.pdb");
    let mut linker = Command::new(env!("CARGO_BIN_EXE_bald"));
    let linked = linker
        .args(["/incremental", "--stats"])
        .args([
            "--no-fork",
            "/machine:x64",
            "/entry:entry",
            "/nodefaultlib",
            "/debug:full",
        ])
        .arg(format!("/out:{}", image.display()))
        .arg(format!("/pdb:{}", pdb.display()))
        .arg(&archive)
        .output()
        .unwrap();
    assert!(linked.status.success(), "{linked:?}");
    assert_eq!(Command::new(image).status().unwrap().code(), Some(42));
    let dump = Command::new("llvm-pdbutil")
        .args(["dump", "-types", "-ids", "-symbols", "-l"])
        .arg(pdb)
        .output()
        .unwrap();
    assert!(dump.status.success(), "{dump:?}");
    let text = String::from_utf8_lossy(&dump.stdout);
    for expected in [
        "ServerValue",
        "helper",
        "increment",
        "first.cpp",
        "second.cpp",
    ] {
        assert!(text.contains(expected), "missing {expected}: {text}");
    }
    assert!(!text.contains("<unknown UDT>"), "{text}");
    let warm = linker.output().unwrap();
    assert!(warm.status.success(), "{warm:?}");
    assert!(
        String::from_utf8_lossy(&warm.stderr).contains("null-link"),
        "{warm:?}"
    );
    // A compiler PDB is a real dependency, even though its object/archive
    // has not changed. Corruption must be diagnosed by a fresh full link.
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(relocated.join("compiler.pdb"))
        .unwrap()
        .write_all(&[1])
        .unwrap();
    let changed = linker.output().unwrap();
    assert!(!changed.status.success(), "{changed:?}");
    assert!(!String::from_utf8_lossy(&changed.stderr).contains("null-link"));
}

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
            .args([
                "dump", "-summary", "-modules", "-files", "-symbols", "-publics", "-l",
            ])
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

/// Independent objects use overlapping type numbers for unrelated records.
/// The final TPI must deduplicate shared types, and both modules' locals must
/// refer to the same remapped complete record (including optimized inlinees).
#[test]
fn pdb_merges_types_and_remaps_module_symbols() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    for optimization in ["-O0", "-O2"] {
        let t = P::new();
        std::fs::write(
            t.path("shared.h"),
            "struct Shared { int value; Shared *next; };\n\
             enum class Choice : unsigned { First=1, Second=2 };\n\
             struct Nested { Shared item; Choice choice; int values[3]; };\n\
             inline int increment(int value) { return value+1; }\n",
        )
        .unwrap();
        let flags = [optimization, "-g", "-gcodeview"];
        let a = t.cc_flags(
            "x86_64-pc-windows-msvc",
            "first.cpp",
            "#include \"shared.h\"\nextern int helper(Shared*);\n\
             extern \"C\" int entry(){ Shared local={41,nullptr}; return helper(&local); }\n",
            &flags,
        );
        let b = t.cc_flags("x86_64-pc-windows-msvc", "second.cpp",
            "struct Extra { double a; long long b; }; Extra extra;\n\
             #include \"shared.h\"\n\
             int helper(Shared *value){ Nested local={*value,Choice::Second,{1,2,3}}; return increment(local.item.value); }\n", &flags);
        let image = t.path("merged.exe");
        let pdb = t.path("merged.pdb");
        let link = || {
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args(["--no-fork", "-e", "entry", "--pdb"])
                .arg(&pdb)
                .arg("-o")
                .arg(&image)
                .args([&a, &b])
                .output()
                .unwrap()
        };
        let output = link();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let before = std::fs::read(&pdb).unwrap();
        let types = pdb_stream(&before, 2);
        let ids = pdb_stream(&before, 4);
        let read32 =
            |bytes: &[u8], at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        assert!(read32(&types, 12) > 0x1000);
        assert!(read32(&ids, 12) > 0x1000);
        let mut shared = Vec::new();
        let mut at = 56;
        let mut index = 0x1000u32;
        while at < types.len() {
            let size = u16::from_le_bytes(types[at..at + 2].try_into().unwrap()) as usize + 2;
            let record = &types[at..at + size];
            let kind = u16::from_le_bytes(record[2..4].try_into().unwrap());
            if kind == 0x1505
                && record[6] & 0x80 == 0
                && record.windows(7).any(|v| v == b"Shared\0")
            {
                shared.push(index);
            }
            at += size;
            index += 1;
        }
        assert_eq!(shared.len(), 1, "shared complete type was not deduplicated");
        let dbi = pdb_stream(&before, 3);
        let read16 = |b: &[u8], at| u16::from_le_bytes(b[at..at + 2].try_into().unwrap()) as usize;
        let global = pdb_stream(&before, read16(&dbi, 12));
        let public = pdb_stream(&before, read16(&dbi, 16));
        let records = pdb_stream(&before, read16(&dbi, 20));
        let mut refs = 0;
        for h in global[16..16 + read32(&global, 8) as usize].chunks_exact(8) {
            let offset = read32(h, 0) as usize - 1;
            let record = &records[offset..];
            if read16(record, 2) == 0x1125 {
                let module = read16(record, 12);
                let target = pdb_stream(&before, 6 + module);
                let target = &target[read32(record, 8) as usize..];
                assert_eq!(read16(target, 2), 0x1110);
                let end = record[14..].iter().position(|&v| v == 0).unwrap();
                assert_eq!(&record[14..14 + end], &target[39..39 + end]);
                refs += 1;
            }
        }
        assert!(refs >= 2);
        let address_start = 28 + read32(&public, 0) as usize;
        let mut previous = (0, 0);
        for offset in public[address_start..].chunks_exact(4) {
            let record = &records[read32(offset, 0) as usize..];
            assert_eq!(read16(record, 2), 0x110e);
            let address = (read16(record, 12), read32(record, 8));
            assert!(address >= previous);
            previous = address;
        }
        assert!(read32(&dbi, 28) >= 4 + 28 * 2);
        let optional = 64
            + [24, 28, 32, 36, 40, 52]
                .into_iter()
                .map(|at| read32(&dbi, at) as usize)
                .sum::<usize>();
        let headers = pdb_stream(&before, read16(&dbi, optional + 10));
        let image_bytes = std::fs::read(&image).unwrap();
        let pe = read32(&image_bytes, 0x3c) as usize;
        let section_start = pe + 24 + read16(&image_bytes, pe + 20);
        assert_eq!(
            headers,
            image_bytes[section_start..section_start + read16(&image_bytes, pe + 6) * 40]
        );
        let mut modi = 64;
        for module in [7, 8] {
            let symbols = pdb_stream(&before, module);
            let symbol_size = read32(&dbi, modi + 36) as usize;
            let mut at = 4;
            let mut shared_udt = false;
            let mut shared_local = false;
            while at < symbol_size {
                let size = u16::from_le_bytes(symbols[at..at + 2].try_into().unwrap()) as usize + 2;
                let record = &symbols[at..at + size];
                let kind = u16::from_le_bytes(record[2..4].try_into().unwrap());
                if kind == 0x1108 && record[8..].starts_with(b"Shared\0") {
                    assert_eq!(read32(record, 4), shared[0]);
                    shared_udt = true;
                }
                if kind == 0x113e && record[10..].starts_with(b"local\0") && module == 7 {
                    assert_eq!(read32(record, 4), shared[0]);
                    shared_local = true;
                }
                at += size;
            }
            assert!(
                shared_udt && (module != 7 || shared_local),
                "module {module} lacks remapped shared type symbols"
            );
            modi += 64;
            for _ in 0..2 {
                modi += dbi[modi..].iter().position(|&b| b == 0).unwrap() + 1;
            }
            modi = modi.next_multiple_of(4);
        }
        if let Ok(dump) = Command::new("llvm-pdbutil")
            .args([
                "dump",
                "-types",
                "-ids",
                "-symbols",
                "-l",
                "-globals",
                "-publics",
                "-section-contribs",
                "-section-map",
                "-section-headers",
            ])
            .arg(&pdb)
            .output()
        {
            assert!(
                dump.status.success(),
                "{}",
                String::from_utf8_lossy(&dump.stderr)
            );
            let text = String::from_utf8_lossy(&dump.stdout);
            for expected in [
                "S_PROCREF",
                "LF_STRUCTURE",
                "LF_FUNC_ID",
                "LF_BUILDINFO",
                "S_GPROC32",
                "S_LOCAL",
                "Shared",
                "line/addr entries",
            ] {
                assert!(text.contains(expected), "missing {expected}: {text}");
            }
            assert!(!text.contains("IPI stream not present"), "{text}");
            assert!(
                !text.contains("S_GPROC32_ID"),
                "procedure IDs must become type references"
            );
            if optimization == "-O2" {
                assert!(
                    text.contains("S_INLINESITE"),
                    "missing inline debug records: {text}"
                );
            }
        }
        let output = link();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            std::fs::read(&pdb).unwrap(),
            before,
            "PDB merge must be deterministic"
        );
    }
}

#[test]
fn pdb_indexes_only_the_selected_comdat_function() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("common.h"),
        "inline __declspec(noinline) int common(int value) { return value + 1; }\n",
    )
    .unwrap();
    let flags = ["-O0", "-g", "-gcodeview"];
    let a = t.cc_flags("x86_64-pc-windows-msvc", "first.cpp", "#include \"common.h\"\nextern int second();\nextern \"C\" int entry() { return common(second()); }\n", &flags);
    let b = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "second.cpp",
        "#include \"common.h\"\nint second() { return common(40); }\n",
        &flags,
    );
    let pdb = t.path("comdat.pdb");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-e", "entry", "--pdb"])
        .arg(&pdb)
        .arg("-o")
        .arg(t.path("comdat.exe"))
        .args([a, b])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(pdb).unwrap();
    let dbi = pdb_stream(&bytes, 3);
    let read16 = |b: &[u8], at| u16::from_le_bytes(b[at..at + 2].try_into().unwrap()) as usize;
    let read32 = |b: &[u8], at| u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize;
    let global = pdb_stream(&bytes, read16(&dbi, 12));
    let records = pdb_stream(&bytes, read16(&dbi, 20));
    let common_refs = global[16..16 + read32(&global, 8)]
        .chunks_exact(8)
        .filter(|h| {
            let record = &records[read32(h, 0) - 1..];
            read16(record, 2) == 0x1125 && record[14..].starts_with(b"common\0")
        })
        .count();
    assert_eq!(
        common_refs, 1,
        "discarded COMDAT must not contribute a procedure reference"
    );
}

#[test]
fn failed_image_or_pdb_write_cleans_up_both_outputs() {
    if !tools() {
        eprintln!("skipping: LLVM tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "cleanup.c",
        "int entry(void) { return 42; }",
        &["-g", "-gcodeview"],
    );
    for fail_image in [false, true] {
        for previous in [false, true] {
            let directory = t.path(&format!("failure-{fail_image}-{previous}"));
            std::fs::create_dir(&directory).unwrap();
            let image = directory.join("app.exe");
            let pdb = directory.join("app.pdb");
            let (blocked, other) = if fail_image {
                (&image, &pdb)
            } else {
                (&pdb, &image)
            };
            std::fs::create_dir(blocked).unwrap();
            let sentinel = blocked.join("keep");
            std::fs::write(&sentinel, b"previous contents").unwrap();
            if previous {
                std::fs::write(other, b"previous artifact").unwrap();
            }
            let output = Command::new(env!("CARGO_BIN_EXE_bald"))
                .args([
                    "--no-fork",
                    "/machine:x64",
                    "/entry:entry",
                    "/nodefaultlib",
                    "/debug:full",
                ])
                .env("RAYON_NUM_THREADS", "2")
                .arg(format!("/out:{}", image.display()))
                .arg(format!("/pdb:{}", pdb.display()))
                .arg(&object)
                .output()
                .unwrap();
            assert!(!output.status.success());
            if previous {
                assert_eq!(std::fs::read(other).unwrap(), b"previous artifact");
            } else {
                assert!(
                    !other.exists(),
                    "failed link left {} behind: {output:?}",
                    other.display()
                );
            }
            assert_eq!(std::fs::read(sentinel).unwrap(), b"previous contents");
        }
    }
}
