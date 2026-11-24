//! Windows PE/COFF import and extended-relocation tests.

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{
    P, assert_exit_in_prefix, assert_runs_42, bald, bald_as_lld_link, bald_msvc, has, hex, pe_data_directory, read_u32,
    readobj, run, run_err, stderr, tools,
};
use std::path::{Path, PathBuf};
use std::process::Command;

/// GNU dlltool: the cross-prefixed name, or the plain one a native MinGW host
/// (MSYS2) installs. LLVM's dlltool writes short imports, which these avoid.
fn gnu_dlltool() -> Option<&'static str> {
    let names: &[&'static str] =
        if cfg!(windows) { &["x86_64-w64-mingw32-dlltool", "dlltool"] } else { &["x86_64-w64-mingw32-dlltool"] };
    names.iter().copied().find(|tool| {
        Command::new(tool)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success() && String::from_utf8_lossy(&output.stdout).contains("GNU"))
    })
}

fn gnu_dlltool_available() -> bool {
    tools() && gnu_dlltool().is_some()
}

/// A GNU (traditional, non-short-import) kernel32 import library exporting
/// ExitProcess, built by mingw dlltool.
fn gnu_kernel32_import_lib(t: &P, stem: &str) -> PathBuf {
    let definition = t.path(&format!("{stem}.def"));
    std::fs::write(&definition, "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    let library = t.path(&format!("{stem}.a"));
    run(Command::new(gnu_dlltool().unwrap()).arg("-d").arg(&definition).arg("-l").arg(&library));
    library
}

/// GNU dlltool import libraries contain ordinary grouped COFF sections rather
/// than Microsoft's short-import records. Their descriptors, per-DLL ILT/IAT
/// blocks, null descriptor, and optional-header directories all need linker
/// participation; copying the selected members verbatim is insufficient.
#[test]
fn traditional_mingw_import_library_builds_a_loadable_table() {
    if !gnu_dlltool_available() {
        eprintln!("skipping: GNU dlltool or LLVM tools unavailable");
        return;
    }
    let t = P::new();
    let library = gnu_kernel32_import_lib(&t, "traditional");
    let object = t.cc(
        "traditional.c",
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned);\nvoid mainCRTStartup(void){ ExitProcess(42); }\n",
    );
    // LLD sizes its import directory to descriptors; GNU spans .idata.
    let bald = t.path("traditional.exe");
    run(bald_msvc("mainCRTStartup", &bald).args([&object, &library]));
    let lld = t.link_lld("traditional_lld.exe", "mainCRTStartup", &[&object, &library]);

    assert_eq!(pe_data_directory(&bald, 1).1, pe_data_directory(&lld, 1).1);
    assert_eq!(pe_data_directory(&bald, 12).1, pe_data_directory(&lld, 12).1);
    assert_ne!(pe_data_directory(&bald, 1).0, 0);
    assert_ne!(pe_data_directory(&bald, 12).0, 0);
    let imports = readobj(&["--coff-imports"], &bald);
    assert!(imports.contains("kernel32.dll") && imports.contains("ExitProcess"), "{imports}");
    assert_runs_42(&bald);
}

/// A link may consume ordinary GNU import members and Microsoft's compact
/// short-import records at the same time. PE has only one import-directory
/// entry, so both forms must share a descriptor terminator and form one
/// contiguous IAT range rather than becoming two independent tables.
#[test]
fn traditional_and_short_import_libraries_share_one_table() {
    if !gnu_dlltool_available() {
        eprintln!("skipping: GNU dlltool or LLVM tools unavailable");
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

    // LLD sizes its import directory to descriptors; GNU spans .idata.
    let bald = t.path("mixed_imports.exe");
    run(bald_msvc("mainCRTStartup", &bald).args([&object, &traditional, &short]));
    let lld = t.link_lld("mixed_imports_lld.exe", "mainCRTStartup", &[&object, &traditional, &short]);

    assert_eq!(pe_data_directory(&bald, 1).1, 60);
    assert_eq!(pe_data_directory(&bald, 1).1, pe_data_directory(&lld, 1).1);
    assert_eq!(pe_data_directory(&bald, 12).1, pe_data_directory(&lld, 12).1);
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
    assert!(imp.contains("ExitProcess"), "ExitProcess not imported:\n{imp}");

    // The IAT data directory must be non-empty and the call must jump through
    // the slot the import directory advertises.
    let iat_rva = imp
        .lines()
        .find_map(|l| l.trim().strip_prefix("ImportAddressTableRVA:"))
        .map(hex)
        .expect("no ImportAddressTableRVA");
    let dis = run(Command::new("llvm-objdump").args(["-d", "--section=.text"]).arg(&exe));
    let base = 0x1_4000_0000u64;
    assert!(
        dis.contains(&format!("{:x}", base + iat_rva)),
        "no indirect jump/call through the IAT slot {:#x}:\n{dis}",
        base + iat_rva
    );

    // Differential: lld-link produces the same import for the same inputs.
    let lld = t.link_lld("a_lld.exe", "mainCRTStartup", &[&o, &lib]);
    let limp = readobj(&["--coff-imports"], &lld);
    assert!(limp.contains("ExitProcess"), "lld import differs");
}

/// lld-link's local imports (LNK4217): `__imp_foo` that no import library
/// supplies, where the link defines `foo`, is a pointer to `foo` with a
/// base relocation, and each object (or `/INCLUDE`) naming it is warned of.
/// On x64, i386 and ARM64, in an executable and a DLL. GNU ld, which
/// GNU-style links follow, leaves `__imp_foo` undefined.
#[test]
fn locally_defined_imports_become_pointers_like_lld() {
    if !tools() || !has("llvm-dlltool") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let importer = "__declspec(dllimport) int foo(void);\n\
                    __declspec(dllimport) extern int dat;\n\
                    __declspec(dllimport) void __stdcall ExitProcess(unsigned);\n\
                    void mainCRTStartup(void){ ExitProcess(foo() + dat); }\n";
    let definer = "int foo(void){ return 40; }\nint dat = 2;\n";
    let kernel32 = t.import_lib("kernel32", &["ExitProcess"]).unwrap();
    let definition = t.path("kernel32_i386.def");
    std::fs::write(&definition, "LIBRARY kernel32.dll\nEXPORTS\nExitProcess@4\n").unwrap();
    let kernel32_i386 = t.path("kernel32_i386.lib");
    run(Command::new("llvm-dlltool").args(["-m", "i386", "-k", "-d"]).arg(&definition).arg("-l").arg(&kernel32_i386));
    let kernel32_arm64 = t.path("kernel32_arm64.lib");
    run(Command::new("llvm-dlltool")
        .args(["-m", "arm64", "-d"])
        .arg(t.path("kernel32.def"))
        .arg("-l")
        .arg(&kernel32_arm64));
    // The warnings, without the linker's name, and the base relocations.
    let link = |mut command: Command, out: &Path, inputs: &[&Path], options: &[&str]| {
        let output = command.arg(format!("/out:{}", out.display())).args(options).args(inputs).output().unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        let warnings: Vec<String> = stderr(&output)
            .lines()
            .filter_map(|line| line.split_once("warning: ").map(|(_, rest)| rest.to_owned()))
            .collect();
        let relocations = readobj(&["--coff-basereloc"], out).lines().filter(|line| line.contains("Type:")).count();
        (warnings, relocations)
    };
    for (target, kernel32, machine, prefix) in [
        ("x86_64-pc-windows-msvc", &kernel32, "/machine:x64", ""),
        ("i686-pc-windows-msvc", &kernel32_i386, "/machine:x86", "_"),
        ("aarch64-pc-windows-msvc", &kernel32_arm64, "/machine:arm64", ""),
    ] {
        let stem = &target[..4];
        let a = t.cc_target(target, &format!("importer_{stem}.c"), importer);
        let b = t.cc_target(target, &format!("definer_{stem}.c"), definer);
        let include = format!("/include:__imp_{prefix}foo");
        for (case, options) in [
            ("exe", &["/entry:mainCRTStartup", "/subsystem:console"][..]),
            ("root", &["/entry:mainCRTStartup", "/subsystem:console", &include]),
            ("dll", &["/dll", "/noentry"]),
        ] {
            let options = [&["/nodefaultlib", machine][..], options].concat();
            let inputs = [a.as_path(), b.as_path(), kernel32.as_path()];
            let extension = if case == "dll" { "dll" } else { "exe" };
            let out = t.path(&format!("local_{case}_{stem}.{extension}"));
            let bald = link(bald_as_lld_link(t.dir.path()), &out, &inputs, &options);
            let lld_out = t.path(&format!("local_{case}_{stem}_lld.{extension}"));
            let lld = link(reference_lld(Flavor::LldLink), &lld_out, &inputs, &options);
            assert_eq!(bald, lld, "{target} {case}");
            let expected = format!(
                "{}: locally defined symbol imported: {prefix}dat (defined in {}) [LNK4217]",
                a.display(),
                b.display()
            );
            assert!(bald.0.contains(&expected), "{:?}", bald.0);
            if case == "exe" && !target.starts_with("aarch64") {
                assert_runs_42(&out);
            }
        }
    }

    // lld-link 23 collects the definition under /OPT:REF and points at the
    // image base; bald keeps what the pointer names.
    let a =
        t.cc_flags("x86_64-pc-windows-msvc", "gc_importer.c", importer, &["-ffunction-sections", "-fdata-sections"]);
    let b = t.cc_flags("x86_64-pc-windows-msvc", "gc_definer.c", definer, &["-ffunction-sections", "-fdata-sections"]);
    let exe = t.path("local_gc.exe");
    run(bald_as_lld_link(t.dir.path())
        .args(["/nodefaultlib", "/entry:mainCRTStartup", "/subsystem:console", "/opt:ref"])
        .arg(format!("/out:{}", exe.display()))
        .args([&a, &b, &kernel32]));
    assert_runs_42(&exe);

    let error = run_err(bald("mainCRTStartup", &t.path("local_gnu.exe")).args([&a, &b, &kernel32]));
    assert!(error.contains("undefined symbol `__imp_foo`"), "{error}");
}

/// lld-link 23 makes a local import of `__imp_x` through an alias of `x`
/// only while `x` is in its symbol table, and its LNK4217 warning names
/// the alias's target and a common's object.
#[test]
fn local_imports_through_aliases_and_commons_match_lld() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let alias = "  .globl y\ny: ret\n  .section .drectve,\"yn\"\n  .ascii \" /alternatename:x=y\"\n";
    for (name, body, expected) in [
        ("unreferenced", alias, Err("x")),
        ("referenced", &format!("  call x\n{alias}")[..], Ok("y (defined in")),
        ("weak", "  .globl y\ny: ret\n  .weak x\n  .set x, y\n", Ok("y (defined in")),
        ("common", "  .comm x,8,3\n", Ok("x (defined in")),
    ] {
        let source = t.path(&format!("local_{name}.s"));
        std::fs::write(&source, format!("  .text\n  .globl f\nf: movq __imp_x(%rip), %rax\n{body}")).unwrap();
        let object = t.path(&format!("local_{name}.obj"));
        run(Command::new("llvm-mc")
            .args(["-triple", "x86_64-pc-windows-msvc", "-filetype=obj", "-o"])
            .arg(&object)
            .arg(&source));
        for (tag, mut linker) in [("bald", bald_as_lld_link(t.dir.path())), ("lld", reference_lld(Flavor::LldLink))] {
            let out = t.path(&format!("local_{name}_{tag}.dll"));
            let linked = linker
                .args(["/dll", "/noentry", "/nodefaultlib", "/include:f"])
                .arg(format!("/out:{}", out.display()))
                .arg(&object)
                .output()
                .unwrap();
            let error = stderr(&linked);
            match expected {
                Err(undefined) => assert!(
                    !linked.status.success() && error.contains("undefined symbol") && error.contains(undefined),
                    "{name} {tag}: {error}"
                ),
                Ok(warning) => {
                    let expected = format!(
                        "{}: locally defined symbol imported: {warning} {}) [LNK4217]",
                        object.display(),
                        object.display()
                    );
                    assert!(linked.status.success() && error.contains(&expected), "{name} {tag}: {error}");
                }
            }
        }
    }
}

/// COFF uses a synthetic first relocation to extend the 16-bit section count.
/// It is metadata rather than a real relocation and malformed counts must fail
/// during parsing instead of truncating, over-allocating, or indexing past EOF.
#[test]
fn extended_coff_relocation_counts_are_supported_and_validated() {
    if !tools() {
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
    let relocation_count = u16::from_le_bytes(bytes[data_header + 32..data_header + 34].try_into().unwrap());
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
    wrong_header_count[data_header + 32..data_header + 34].copy_from_slice(&(u16::MAX - 1).to_le_bytes());
    rejects("extended_wrong_header_count", wrong_header_count, "not 0xffff");
    let mut too_few = bytes.clone();
    too_few[relocation_pointer..relocation_pointer + 4].copy_from_slice(&(u16::MAX as u32).to_le_bytes());
    rejects("extended_too_few", too_few, "fewer than 0xffff");
    let mut beyond_file = bytes;
    beyond_file[relocation_pointer..relocation_pointer + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    rejects("extended_beyond_file", beyond_file, "past the");
}

/// `/IGNORE:4217` silences the LNK4217 warning of a local import, as in
/// lld-link; the pointer is made all the same. Any other number, one Bald
/// has no warning for among them, is taken and ignored, as lld-link 23
/// takes it.
#[test]
fn ignore_4217_silences_local_import_warnings() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let source = t.path("ignored.s");
    std::fs::write(&source, "  .text\n  .globl f, x\nf: movq __imp_x(%rip), %rax\n  ret\nx: ret\n").unwrap();
    let object = t.path("ignored.obj");
    run(Command::new("llvm-mc")
        .args(["-triple", "x86_64-pc-windows-msvc", "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&source));
    for (ignore, option) in [
        (false, None),
        (true, Some("/ignore:4217")),
        (true, Some("/IGNORE:4075,4217")),
        (false, Some("/ignore:4286,4075")),
    ] {
        for (tag, mut linker) in [("bald", bald_as_lld_link(t.dir.path())), ("lld", reference_lld(Flavor::LldLink))] {
            let out = t.path(&format!("ignored_{tag}.dll"));
            linker
                .args(["/dll", "/noentry", "/nodefaultlib", "/include:f"])
                .arg(format!("/out:{}", out.display()))
                .arg(&object);
            linker.args(option);
            let linked = linker.output().unwrap();
            let error = stderr(&linked);
            assert!(linked.status.success(), "{tag}: {error}");
            assert_eq!(error.contains("LNK4217"), !ignore, "{tag} {option:?}: {error}");
        }
    }
}

/// A definition of `__imp_x` supplies references to it even where /OPT:REF
/// collects it, as lld-link resolves before GC: rustc defines its own
/// `__imp_` pointers in NODUPLICATES COMDATs, and Chromium's chrome.dll
/// (`/WX`) refers to some only from dead sections. No local import is made
/// and no LNK4217 warned of; a live reference still uses the definition.
#[test]
fn collected_imp_definitions_are_not_local_imports() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let assemble = |stem: &str, text: &str| {
        let source = t.path(&format!("{stem}.s"));
        std::fs::write(&source, text).unwrap();
        let object = t.path(&format!("{stem}.obj"));
        run(Command::new("llvm-mc")
            .args(["-triple", "x86_64-pc-windows-msvc", "-filetype=obj", "-o"])
            .arg(&object)
            .arg(&source));
        object
    };
    let definer = assemble(
        "definer",
        "  .section .rdata,\"dr\"\n  .globl x\nx: .quad 42\n\
         \x20 .section .data,\"dw\",one_only,__imp_x\n  .globl __imp_x\n  .p2align 3\n__imp_x: .quad x\n",
    );
    let user = assemble(
        "user",
        "  .section .text,\"xr\",one_only,keep\n  .globl keep\nkeep: ret\n\
         \x20 .section .text,\"xr\",one_only,user\n  .globl user\nuser: movq __imp_x(%rip), %rax\n  ret\n",
    );
    for root in ["keep", "user"] {
        for option in ["/OPT:REF", "/OPT:NOREF"] {
            for (tag, mut linker) in [("bald", bald_as_lld_link(t.dir.path())), ("lld", reference_lld(Flavor::LldLink))]
            {
                let out = t.path(&format!("collected_{tag}.dll"));
                linker
                    .args(["/dll", "/noentry", "/nodefaultlib", "/WX", option])
                    .arg(format!("/include:{root}"))
                    .arg(format!("/out:{}", out.display()))
                    .args([&definer, &user]);
                let linked = linker.output().unwrap();
                assert!(linked.status.success(), "{tag} {root} {option}: {}", stderr(&linked));
            }
        }
    }
}
