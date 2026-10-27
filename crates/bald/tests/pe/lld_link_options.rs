//! lld-link's options and defaults, run as `lld-link` and compared with the
//! real lld-link where it is installed.

use bald_test_support_base::bald_executable;
use bald_test_support_base::fs::make_file_link;
use bald_test_support_lld::{Flavor, reference_lld, reference_lld_path};
use bald_test_support_pe::pe::{
    P, assert_ok, assert_runs_42, bald, bald_as_lld_link, contains_bytes, file_has_u64, has,
    header_field, hex, pe_has_section, pe_section_bytes, readobj, run, run_err, stderr, tools,
};
use std::{fs, path::Path, process::Command};

/// The PE header fields lld-link's options set.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
struct Headers {
    timestamp: u32,
    characteristics: u16,
    image_base: u64,
    checksum: u32,
    subsystem: u16,
    dll_characteristics: u16,
}

fn headers(image: &Path) -> Headers {
    let bytes = fs::read(image).unwrap();
    let u16_at = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let coff = u32_at(0x3c) as usize + 4;
    let optional = coff + 20;
    Headers {
        timestamp: u32_at(coff + 4),
        characteristics: u16_at(coff + 18),
        image_base: u64::from_le_bytes(bytes[optional + 24..optional + 32].try_into().unwrap()),
        checksum: u32_at(optional + 64),
        subsystem: u16_at(optional + 68),
        dll_characteristics: u16_at(optional + 70),
    }
}

/// The debug directory as llvm-readobj prints it, without the addresses
/// that differ between linkers.
fn debug_directory(image: &Path) -> String {
    readobj(&["--coff-debug-directory"], image)
        .lines()
        .filter(|line| {
            ![
                "AddressOfRawData",
                "PointerToRawData",
                "TimeDateStamp",
                "PDBGUID",
                "File:",
            ]
            .iter()
            .any(|field| line.contains(field))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

struct Inputs {
    t: P,
    dll: std::path::PathBuf,
    exe: std::path::PathBuf,
}

fn inputs() -> Option<Inputs> {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return None;
    }
    let t = P::new();
    let dll = t.cc("api.c", "int api(int x){ return x + 1; }\n");
    let exe = t.cc("main.c", "int main(void){ return 42; }\n");
    Some(Inputs { t, dll, exe })
}

/// Link with Bald as `lld-link`, and with the reference lld-link.
fn link_both(t: &P, name: &str, args: &[&str], input: &Path) -> (Headers, Option<Headers>) {
    let bald = t.path(&format!("{name}.bald"));
    run(bald_as_lld_link(t.dir.path())
        .args(["/nologo", "/nodefaultlib", "/timestamp:0"])
        .args(args)
        .arg(format!("/out:{}", bald.display()))
        .arg(input));
    let lld = t.path(&format!("{name}.lld"));
    let output = reference_lld(Flavor::LldLink)
        .args(["/nologo", "/nodefaultlib", "/timestamp:0"])
        .args(args)
        .arg(format!("/out:{}", lld.display()))
        .arg(input)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "lld-link {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        debug_directory(&bald),
        debug_directory(&lld),
        "debug directories differ for {args:?}"
    );
    let lld = Some(headers(&lld));
    (headers(&bald), lld)
}

const TERMINAL_SERVER_AWARE: u16 = 0x8000;
const HIGH_ENTROPY_VA: u16 = 0x20;

/// lld-link marks EXEs Terminal Server aware, bases 64-bit DLLs at
/// 0x180000000, and gives a DLL without /SUBSYSTEM the GUI subsystem. A
/// GNU-style (MinGW) command line keeps GNU ld's defaults.
#[test]
fn lld_link_defaults_differ_from_gnu_defaults() {
    let Some(Inputs { t, dll, exe }) = inputs() else {
        return;
    };
    let (image, lld) = link_both(&t, "exe", &["/entry:main"], &exe);
    assert_eq!(image.image_base, 0x1_4000_0000);
    assert_eq!(image.subsystem, 3);
    assert_ne!(image.dll_characteristics & TERMINAL_SERVER_AWARE, 0);
    assert_eq!(Some(image), lld.or(Some(image)));

    let (image, lld) = link_both(&t, "dll", &["/dll", "/noentry", "/export:api"], &dll);
    assert_eq!(image.image_base, 0x1_8000_0000);
    assert_eq!(image.subsystem, 2);
    assert_eq!(image.dll_characteristics & TERMINAL_SERVER_AWARE, 0);
    assert_eq!(Some(image), lld.or(Some(image)));

    // An explicit /BASE and /SUBSYSTEM still win.
    let (image, _) = link_both(
        &t,
        "based",
        &["/dll", "/noentry", "/base:0x10000000", "/subsystem:console"],
        &dll,
    );
    assert_eq!((image.image_base, image.subsystem), (0x1000_0000, 3));

    // WinMain alone infers the GUI subsystem; no entry function, no subsystem.
    let gui = t.cc(
        "gui.c",
        "int WinMain(void*a,void*b,char*c,int d){ return 0; }\n",
    );
    let (image, lld) = link_both(&t, "gui", &["/entry:WinMain"], &gui);
    assert_eq!(image.subsystem, 2);
    assert_eq!(Some(image), lld.or(Some(image)));
    let none = t.cc("none.c", "int entry(void){ return 0; }\n");
    let error = run_err(
        bald_as_lld_link(t.dir.path())
            .args(["/entry:entry", "/nodefaultlib"])
            .arg(format!("/out:{}", t.path("none.exe").display()))
            .arg(&none),
    );
    assert!(error.contains("subsystem must be defined"), "{error}");

    // GNU-style links, and command lines mixing GNU options with /options,
    // keep the GNU defaults.
    let gnu = t.path("gnu.dll");
    run(bald("api", &gnu).arg("-shared").arg(&dll));
    let image = headers(&gnu);
    // GNU ld's 64-bit DLL base, which lld-link shares.
    assert_eq!((image.image_base, image.subsystem), (0x1_8000_0000, 3));
    let gnu_exe = t.path("gnu.exe");
    run(bald("main", &gnu_exe).arg("/opt:ref").arg(&exe));
    assert_eq!(
        headers(&gnu_exe).dll_characteristics & TERMINAL_SERVER_AWARE,
        0
    );
}

/// lld-link requires a DLL's entry point, `_DllMainCRTStartup` unless
/// /ENTRY names another, and /NOENTRY lifts that. GNU-style links keep
/// GNU ld's leniency.
#[test]
fn dll_entry_point_must_be_defined_unless_noentry() {
    let Some(Inputs { t, dll, .. }) = inputs() else {
        return;
    };
    let link = |args: &[&str]| {
        let mut command = bald_as_lld_link(t.dir.path());
        command
            .args(["/dll", "/nodefaultlib"])
            .args(args)
            .arg(format!("/out:{}", t.path("entry.dll").display()))
            .arg(&dll);
        command
    };
    let error = run_err(&mut link(&[]));
    assert!(
        error.contains("undefined symbol: _DllMainCRTStartup"),
        "{error}"
    );
    let error = run_err(&mut link(&["/entry:missing"]));
    assert!(error.contains("undefined symbol: missing"), "{error}");
    run(&mut link(&["/noentry"]));
    assert_eq!(
        header_field(&t.path("entry.dll"), "AddressOfEntryPoint"),
        "0x0"
    );
    run(&mut link(&["/entry:api"]));
    // A slash-option command line from a non-lld-link program is lld-link's.
    let error = run_err(
        Command::new(bald_executable())
            .args(["--no-fork", "/dll", "/nodefaultlib"])
            .arg(format!("/out:{}", t.path("slash.dll").display()))
            .arg(&dll),
    );
    assert!(error.contains("_DllMainCRTStartup"), "{error}");
    // GNU-style: a DLL without an entry point links, entry 0.
    run(Command::new(bald_executable())
        .args(["--no-fork", "-shared", "-o"])
        .arg(t.path("gnu.dll"))
        .arg(&dll));
}

/// Each header flag lands where lld-link puts it.
#[test]
fn header_flags_match_lld_link() {
    let Some(Inputs { t, dll, exe }) = inputs() else {
        return;
    };
    let dll_args = ["/dll", "/noentry", "/export:api"];
    // (options, linked as an EXE, expected Characteristics bits, expected
    // DllCharacteristics bits set, cleared)
    #[rustfmt::skip]
    let cases: &[(&[&str], bool, u16, u16, u16)] = &[
        (&["/allowbind:no"], false, 0, 0x0800, 0),
        (&["/allowbind"], false, 0, 0, 0x0800),
        (&["/allowisolation:no"], false, 0, 0x0200, 0),
        (&["/appcontainer"], false, 0, 0x1000, 0),
        (&["/appcontainer:no"], false, 0, 0, 0x1000),
        (&["/integritycheck"], false, 0, 0x0080, 0),
        (&["/integritycheck:no"], false, 0, 0, 0x0080),
        (&["/swaprun:cd"], false, 0x0400, 0, 0),
        (&["/swaprun:net"], false, 0x0800, 0, 0),
        (&["/swaprun:cd,net"], false, 0x0c00, 0, 0),
        (&["/driver"], false, 0, 0, 0x2000),
        (&["/driver:wdm"], false, 0, 0x2000, 0),
        (&["/driver:uponly"], false, 0x4000, 0, 0x2000),
        (&["/driver:uponly,wdm"], false, 0x4000, 0x2000, 0),
        (&["/highentropyva:no"], false, 0, 0, HIGH_ENTROPY_VA),
        (&["/highentropyva"], false, 0, HIGH_ENTROPY_VA, 0),
        (&["/highentropyva:no"], true, 0, TERMINAL_SERVER_AWARE, HIGH_ENTROPY_VA),
        (&["/tsaware:no"], true, 0, HIGH_ENTROPY_VA, TERMINAL_SERVER_AWARE),
        (&["/tsaware"], false, 0, 0, TERMINAL_SERVER_AWARE),
        (&["/emittoolversioninfo"], false, 0, 0, 0),
        (&["/emittoolversioninfo:no"], false, 0, 0, 0),
    ];
    for (index, &(options, as_exe, file_bits, set, clear)) in cases.iter().enumerate() {
        let mut args: Vec<&str> = if as_exe {
            vec!["/entry:main"]
        } else {
            dll_args.to_vec()
        };
        args.extend(options);
        let input = if as_exe { &exe } else { &dll };
        let (image, lld) = link_both(&t, &format!("flags{index}"), &args, input);
        assert_eq!(image.characteristics & file_bits, file_bits, "{options:?}");
        assert_eq!(image.dll_characteristics & set, set, "{options:?}");
        assert_eq!(image.dll_characteristics & clear, 0, "{options:?}");
        if let Some(lld) = lld {
            assert_eq!(image, lld, "{options:?}");
        }
    }
    // A driver with /SUBSYSTEM:NATIVE and lld-link's /DRIVER:WDM entry.
    let driver = t.cc("driver.c", "long _NtProcessStartup(void*a){ return 0; }\n");
    let (image, lld) = link_both(&t, "driver", &["/driver:wdm", "/subsystem:native"], &driver);
    assert_eq!(image.subsystem, 1);
    assert_ne!(image.dll_characteristics & 0x2000, 0);
    if let Some(lld) = lld {
        assert_eq!(image, lld);
    }
}

/// The extended DLL characteristics travel in the debug directory, and
/// /NODBGDIRMERGE and /BUILD-ID shape it as lld-link does.
#[test]
fn debug_directory_options_match_lld_link() {
    let Some(Inputs { t, dll, exe }) = inputs() else {
        return;
    };
    let dll_args = ["/dll", "/noentry", "/export:api"];
    for (index, (options, value)) in [
        (&["/cetcompatstrict"][..], "02000000"),
        (&["/cetipvalidationrelaxed"][..], "04000000"),
        (&["/cetdynamicapisinproc"][..], "08000000"),
        (
            &["/functionpadmin:6", "/hotpatchcompatible"][..],
            "80000000",
        ),
        (
            &[
                "/cetcompat",
                "/cetcompatstrict",
                "/cetipvalidationrelaxed",
                "/cetdynamicapisinproc",
            ][..],
            "0F000000",
        ),
        (
            &["/cetcompat", "/cetcompatstrict", "/cetcompatstrict:no"][..],
            "01000000",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let args: Vec<&str> = dll_args.iter().chain(options).copied().collect();
        link_both(&t, &format!("ex{index}"), &args, &dll);
        let directory = readobj(
            &["--coff-debug-directory"],
            &t.path(&format!("ex{index}.bald")),
        );
        assert!(
            directory.contains("ExtendedDLLCharacteristics") && directory.contains(value),
            "{options:?}:\n{directory}"
        );
    }
    let error = run_err(
        bald_as_lld_link(t.dir.path())
            .args(dll_args)
            .arg("/hotpatchcompatible")
            .arg(format!("/out:{}", t.path("hot.dll").display()))
            .arg(&dll),
    );
    assert!(
        error.contains("requires at least 6 bytes of /functionpadmin"),
        "{error}"
    );

    link_both(
        &t,
        "cvinfo",
        &["/dll", "/noentry", "/cetcompat", "/nodbgdirmerge"],
        &dll,
    );
    assert!(pe_has_section(&t.path("cvinfo.bald"), b".cvinfo"));
    link_both(&t, "build-id", &["/entry:main", "/build-id"], &exe);
    let directory = readobj(&["--coff-debug-directory"], &t.path("build-id.bald"));
    assert!(directory.contains("CodeView"), "{directory}");
    assert!(!t.path("build-id.pdb").exists());
    link_both(&t, "no-build-id", &["/entry:main", "/build-id:no"], &exe);
    assert!(
        !readobj(&["--coff-debug-directory"], &t.path("no-build-id.bald")).contains("CodeView")
    );
}

/// lld-link's /DEBUG values apply in turn: FULL (and NOGHASH, FASTLINK)
/// writes a PDB and keeps DWARF, DWARF keeps DWARF and writes the symbol
/// table, SYMTAB writes the symbol table, NODWARF and NOSYMTAB undo those,
/// and NONE turns everything off. Any FULL or DWARF writes a CodeView
/// debug directory entry, of zeros without a PDB.
#[test]
fn last_debug_option_decides_pdb_dwarf_and_symbol_table() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "dw.c",
        "int main(void){ return 42; }\n",
        &["-gdwarf"],
    );
    let facts = |image: &Path| {
        let pdb = image.with_extension("pdb");
        let facts = (
            readobj(&["--sections"], image).contains(".debug_info"),
            !readobj(&["--file-headers"], image).contains("SymbolCount: 0"),
            pdb.exists(),
            match readobj(&["--coff-debug-directory"], image) {
                debug if debug.contains("PDBSignature: 0x0") => "zeros",
                debug if debug.contains("PDBSignature: 0x53445352") => "RSDS",
                _ => "none",
            },
        );
        let _ = fs::remove_file(pdb);
        facts
    };
    for (index, (options, expected)) in [
        (
            &["/debug:dwarf", "/debug:none"][..],
            (false, false, false, "none"),
        ),
        (
            &["/debug:symtab", "/debug:none"][..],
            (false, false, false, "none"),
        ),
        (&["/debug:dwarf", "/debug"][..], (true, true, true, "RSDS")),
        (
            &["/debug:dwarf,nosymtab"][..],
            (true, false, false, "zeros"),
        ),
        (
            &["/debug", "/debug:nodwarf"][..],
            (false, false, true, "RSDS"),
        ),
        (&["/debug", "/debug:dwarf"][..], (true, true, true, "RSDS")),
        (&["/debug:symtab"][..], (false, true, false, "none")),
        (&["/debug:symtab,dwarf"][..], (true, true, false, "zeros")),
        (
            &["/debug:dwarf", "/debug:symtab"][..],
            (true, true, false, "zeros"),
        ),
        (&["/debug:noghash"][..], (true, false, true, "RSDS")),
        (&["/debug:fastlink"][..], (true, false, true, "RSDS")),
        (&["/pdb:x.pdb"][..], (false, false, false, "none")),
    ]
    .into_iter()
    .enumerate()
    {
        let out = t.path(&format!("d{index}.exe"));
        let link = |mut command: Command| {
            run(command
                .args([
                    "/nologo",
                    "/nodefaultlib",
                    "/entry:main",
                    "/subsystem:console",
                ])
                .args(options)
                .arg(format!("/out:{}", out.display()))
                .arg(&object));
            facts(&out)
        };
        assert_eq!(
            link(bald_as_lld_link(t.dir.path())),
            expected,
            "{options:?}"
        );
        assert_eq!(
            link(reference_lld(Flavor::LldLink)),
            expected,
            "lld-link {options:?}"
        );
    }
    assert!(!t.path("x.pdb").exists());
}

/// lld-link's /DEBUG:SYMTAB lists its input files' symbols: the linker's
/// own (`__guard_*`, the pseudo-relocation list bounds) only where an input
/// refers to one.
#[test]
fn debug_symtab_lists_linker_symbols_inputs_use() {
    if !tools() || !has("llvm-nm") {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "s.c",
        "extern char __guard_fids_count;\n\
         char *volatile count = &__guard_fids_count;\n\
         int main(void){ return count != 0 ? 42 : 0; }\n",
        &[],
    );
    let names = |mut command: Command, out: &Path| {
        run(command
            .args([
                "/nologo",
                "/nodefaultlib",
                "/entry:main",
                "/subsystem:console",
            ])
            .arg("/debug:symtab")
            .arg(format!("/out:{}", out.display()))
            .arg(&object));
        let mut names: Vec<String> = run(Command::new("llvm-nm").arg(out))
            .lines()
            .filter_map(|line| line.split_whitespace().last().map(str::to_owned))
            .collect();
        names.sort();
        names
    };
    let bald = names(bald_as_lld_link(t.dir.path()), &t.path("b.exe"));
    assert_eq!(bald, ["__guard_fids_count", "count", "main"], "{bald:?}");
    assert_eq!(
        bald,
        names(reference_lld(Flavor::LldLink), &t.path("l.exe"))
    );
}

/// lld-link writes long section names (`/N`, into the string table) only
/// for discardable sections; one mapped at run time keeps its first 8
/// bytes, which a program finds by. Each long name warns unless some
/// /DEBUG value, even an undone one, is DWARF.
#[test]
fn long_section_names_only_for_discardable_sections() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let source = t.path("long.s");
    fs::write(
        &source,
        "  .text\n  .globl main\nmain:\n  movl $42, %eax\n  retq\n\
         \x20 .section .mydata_long,\"dw\"\n  .long 1\n\
         \x20 .section .discard_long,\"dD\"\n  .long 2\n",
    )
    .unwrap();
    let object = t.path("long.obj");
    run(Command::new("llvm-mc")
        .args(["-triple", "x86_64-pc-windows-msvc", "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&source));
    for (index, options) in [
        &[][..],
        &["/debug:dwarf"][..],
        &["/debug:dwarf", "/debug:none"][..],
        &["/debug:dwarf", "/debug:symtab"][..],
        &["/debug:symtab"][..],
    ]
    .into_iter()
    .enumerate()
    {
        let link = |mut command: Command, name: &str| {
            let out = t.path(&format!("{name}{index}.exe"));
            let output = command
                .args([
                    "/nologo",
                    "/nodefaultlib",
                    "/entry:main",
                    "/subsystem:console",
                ])
                .args(options)
                .arg(format!("/out:{}", out.display()))
                .arg(&object)
                .output()
                .unwrap();
            assert_ok(&output);
            let names: Vec<String> = readobj(&["--sections"], &out)
                .lines()
                .filter_map(|line| line.trim().strip_prefix("Name: "))
                .filter(|name| name.starts_with(".mydata") || name.starts_with(".discard"))
                .map(str::to_owned)
                .collect();
            let warned = stderr(&output)
                .matches("is longer than 8 characters")
                .count();
            (names, warned)
        };
        let bald = link(bald_as_lld_link(t.dir.path()), "b");
        assert_eq!(
            bald.0,
            [
                ".mydata_ (2E 6D 79 64 61 74 61 5F)",
                ".discard_long (2F 34 00 00 00 00 00 00)"
            ],
            "{options:?}"
        );
        assert_eq!(bald.1, usize::from(index == 0 || index == 4), "{options:?}");
        assert_eq!(
            bald,
            link(reference_lld(Flavor::LldLink), "l"),
            "{options:?}"
        );
    }
}

/// `#pragma comment(linker, ...)` /SUBSYSTEM, /STACK and /RELEASE replace
/// the command line's (a subsystem version sets the OS version too), and
/// /ENTRY applies unless the command line names one; empty /NODEFAULTLIB:
/// and /DEFAULTLIB: and a self /MERGE do nothing. As lld-link.
#[test]
fn drectve_image_settings_match_lld_link() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "pragma.c",
        "#pragma comment(linker, \"/SUBSYSTEM:WINDOWS,6.2 /STACK:0x300000,0x3000\")\n\
         #pragma comment(linker, \"/ENTRY:pragma_entry /RELEASE /NODEFAULTLIB: /DEFAULTLIB:\")\n\
         #pragma comment(linker, \"/MERGE:.text=.text\")\n\
         int pragma_entry(void){ return 42; }\n\
         int main(void){ return 7; }\n",
    );
    let fields = [
        "AddressOfEntryPoint",
        "Subsystem",
        "MajorOperatingSystemVersion",
        "MinorOperatingSystemVersion",
        "MajorSubsystemVersion",
        "SizeOfStackReserve",
        "SizeOfStackCommit",
    ];
    for (name, options) in [
        ("plain", &[][..]),
        (
            "cli",
            &[
                "/entry:main",
                "/subsystem:console,5.2",
                "/osversion:10.0",
                "/stack:0x100000",
            ][..],
        ),
    ] {
        let out = t.path(&format!("{name}.exe"));
        let link = |mut command: Command| {
            run(command
                .args(["/nologo", "/nodefaultlib"])
                .args(options)
                .arg(format!("/out:{}", out.display()))
                .arg(&object));
            let values: Vec<String> = fields.iter().map(|f| header_field(&out, f)).collect();
            let checksum = header_field(&out, "CheckSum");
            (values, checksum)
        };
        let (bald, checksum) = link(bald_as_lld_link(t.dir.path()));
        assert_ne!(checksum, "0x0", "{name}");
        assert!(bald[1].contains("WINDOWS_GUI"), "{name}: {bald:?}");
        assert_eq!(&bald[2..], ["6", "2", "6", "3145728", "12288"], "{name}");
        if name == "plain" {
            assert_runs_42(&out);
        }
        assert_eq!(bald, link(reference_lld(Flavor::LldLink)).0, "{name}");
    }
}

/// GNU ld takes no image settings from `.drectve`: a GNU-style link
/// leaves /ENTRY, /SUBSYSTEM, /STACK and /RELEASE to the command line.
#[test]
fn gnu_style_links_ignore_drectve_image_settings() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        "x86_64-w64-mingw32",
        "pragma.c",
        "#pragma comment(linker, \"/SUBSYSTEM:WINDOWS,6.2 /STACK:0x300000,0x3000\")\n\
         #pragma comment(linker, \"/ENTRY:pragma_entry /RELEASE\")\n\
         int pragma_entry(void){ return 7; }\n\
         int start(void){ return 42; }\n",
        &[],
    );
    let out = t.path("gnu.exe");
    run(bald("start", &out).args(["-m", "i386pep"]).arg(&object));
    assert!(header_field(&out, "Subsystem").contains("WINDOWS_CUI"));
    assert_eq!(header_field(&out, "SizeOfStackReserve"), "2097152");
    assert_eq!(header_field(&out, "CheckSum"), "0x0");
    assert_runs_42(&out);
}

/// /PDBSOURCEPATH makes relative module, object and source names absolute
/// under it, in its own path style, as lld-link's pdbMakeAbsolute() does.
#[test]
fn pdb_source_path_names_modules_and_sources() {
    if !tools() || !has("llvm-pdbutil") {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    fs::create_dir(t.path("sub")).unwrap();
    fs::write(t.path("sub/r.c"), "int main(void){ return 42; }\n").unwrap();
    run(Command::new("clang").current_dir(t.dir.path()).args([
        "--target=x86_64-pc-windows-msvc",
        "-g",
        "-gcodeview",
        "-fdebug-compilation-dir=.",
        "-c",
        "sub/r.c",
        "-o",
        "sub/r.obj",
    ]));
    let names = |mut command: Command, base: &str| {
        run(command
            .current_dir(t.dir.path())
            .args([
                "/nologo",
                "/nodefaultlib",
                "/entry:main",
                "/subsystem:console",
            ])
            .args(["/debug", "/out:r.exe", "sub/r.obj"])
            .arg(format!("/pdbsourcepath:{base}")));
        let dump = run(Command::new("llvm-pdbutil")
            .args(["dump", "--modules", "--files"])
            .arg(t.path("r.pdb")));
        let lines: Vec<String> = dump
            .lines()
            .map(str::trim)
            .filter(|line| {
                line.starts_with("Mod 0000") || line.starts_with("Obj: `") || line.contains("MD5")
            })
            .filter(|line| !line.contains("``"))
            .map(str::to_owned)
            .collect();
        lines
    };
    for (base, object, source) in [
        ("C:\\src", "C:\\src\\sub\\r.obj", "C:\\src\\sub\\r.c"),
        ("/src/x", "/src/x/sub/r.obj", "/src/x/sub/r.c"),
    ] {
        let bald = names(bald_as_lld_link(t.dir.path()), base);
        assert!(
            bald.iter()
                .any(|line| line.contains(&format!("`{object}`")))
                && bald.iter().any(|line| line.ends_with(source)),
            "{base}: {bald:#?}"
        );
        let lld = names(reference_lld(Flavor::LldLink), base);
        assert_eq!(bald, lld, "{base}");
    }
}

/// Like lld-link's, the PDB ends with a `* Linker *` module: no object, the
/// PDB's path in the EC table, the linker's compile record, and an
/// environment block of the directory, program, PDB and options (inputs
/// left out), then one `S_SECTION` per image section.
#[test]
fn pdb_has_lld_links_linker_module() {
    if !tools() || !has("llvm-pdbutil") {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    fs::write(t.path("m.c"), "int main(void){ return 42; }\n").unwrap();
    run(Command::new("clang").current_dir(t.dir.path()).args([
        "--target=x86_64-pc-windows-msvc",
        "-g",
        "-gcodeview",
        "-c",
        "m.c",
    ]));
    let dump = |mut command: Command| {
        run(command.current_dir(t.dir.path()).args([
            "/nodefaultlib",
            "/entry:main",
            "/subsystem:console",
            "/debug",
            "/out:m.exe",
            "m.o",
        ]));
        let text = run(Command::new("llvm-pdbutil")
            .args(["dump", "--modules", "--symbols", "--modi=1"])
            .arg(t.path("m.pdb")));
        // Section layouts differ between the linkers.
        text.lines()
            .map(str::trim)
            .take_while(|line| !line.contains("S_SECTION"))
            .filter(|line| !line.is_empty() && !line.contains("debug stream"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let bald = dump(bald_as_lld_link(t.dir.path()));
    let text = bald.join("\n");
    for expected in [
        "Mod 0001 | `* Linker *`:",
        "Obj: ``:",
        "S_OBJNAME [size = 20] sig=0, `* Linker *`",
        "Ver = LLVM Linker, language = link",
        "backend = 14.10.25019.0",
        "- /nodefaultlib /entry:main /subsystem:console /debug /out:m.exe",
    ] {
        assert!(text.contains(expected), "{expected}:\n{text}");
    }
    let pdb = t.path("m.pdb");
    let pdb = if cfg!(unix) {
        pdb.canonicalize().unwrap()
    } else {
        pdb
    };
    let pdb = pdb.display().to_string();
    assert!(text.contains(&format!("pdb file ni: 1 `{pdb}`")), "{text}");
    assert!(text.contains(&format!("- {pdb}")), "{text}");
    assert!(
        run(Command::new("llvm-pdbutil")
            .args(["dump", "--symbols", "--modi=1"])
            .arg(t.path("m.pdb")))
        .contains("S_SECTION")
    );
    // lld-link names itself by its argv[0], made absolute: run the reference
    // under the name Bald ran as, so both PDBs record the same path.
    let name = t.path(&format!("lld-link{}", std::env::consts::EXE_SUFFIX));
    fs::remove_file(&name).unwrap();
    make_file_link(reference_lld_path(Flavor::LldLink), &name).unwrap();
    let lld = dump(Command::new(&name));
    assert_eq!(bald, lld);
}

/// A program calling imports through thunks, from two DLLs and a
/// delay-loaded third, linked `/debug /opt:ref` by Bald (as lld-link) into
/// `bld/` and, where installed, by lld-link into `lld/`: directories of the
/// same length, so both PDB paths are too. Returns the PDBs.
fn import_pdbs() -> Option<(P, std::path::PathBuf, Option<std::path::PathBuf>)> {
    if !tools() || !has("llvm-pdbutil") || !has("llvm-dlltool") {
        eprintln!("skipping: LLVM PE tools unavailable");
        return None;
    }
    let t = P::new();
    fs::write(
        t.path("a.c"),
        "void *__stdcall Foo(int);void *__stdcall Bar(int);int Tick(void);\
         __declspec(dllimport) void __stdcall ExitProcess(unsigned);\
         int helper(int x){return x*2;}int g=3;\
         void entry(void){Foo(1);Bar(2);Tick();ExitProcess(helper(g));}\
         void *__delayLoadHelper2(unsigned *d,void **slot){(void)d;return *slot;}\n",
    )
    .unwrap();
    run(Command::new("clang").current_dir(t.dir.path()).args([
        "--target=x86_64-pc-windows-msvc",
        "-g",
        "-gcodeview",
        "-O1",
        "-c",
        "a.c",
    ]));
    let libraries = [
        t.import_lib("kernel32", &["ExitProcess", "Tick"])?,
        t.import_lib("foo", &["Foo"])?,
        t.import_lib("bar", &["Bar"])?,
    ];
    let link = |mut command: Command, dir: &str| {
        fs::create_dir_all(t.path(dir)).unwrap();
        run(command
            .current_dir(t.dir.path())
            .args([
                "/nodefaultlib",
                "/entry:entry",
                "/subsystem:console",
                "/debug",
                "/opt:ref",
                "/delayload:foo.dll",
                "/include:helper",
            ])
            .arg(format!("/out:{dir}/x.exe"))
            .arg("a.o")
            .args(&libraries));
        t.path(&format!("{dir}/x.pdb"))
    };
    let bald = link(bald_as_lld_link(t.dir.path()), "bld");
    let lld = Some(link(reference_lld(Flavor::LldLink), "lld"));
    Some((t, bald, lld))
}

/// `line` without what differs between the linkers' layouts: module
/// indices, addresses and stream numbers.
fn layout_free(line: &str) -> String {
    let words: Vec<&str> = line.split(' ').collect();
    let mut out = Vec::with_capacity(words.len());
    for (i, word) in words.iter().enumerate() {
        let core = word.trim_end_matches(',');
        let rest = &word[core.len()..];
        let after = |key: &[&str]| i >= key.len() && words[i - key.len()..i] == *key;
        let masked = if core.len() > 5 && core.as_bytes()[4] == b':' {
            "S:O"
        } else if (after(&["mod", "="]) || after(&["stream:"])) && core != "65535" {
            "N"
        } else {
            core
        };
        out.push(format!("{masked}{rest}"));
    }
    out.join(" ")
}

/// Each `<dll>` and `Import:<dll>` module's record and symbols.
fn import_modules(pdb: &Path) -> Vec<String> {
    let text = run(Command::new("llvm-pdbutil")
        .args(["dump", "--modules", "--symbols", "--section-contribs"])
        .arg(pdb));
    let mut out = Vec::new();
    let mut keep = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with("Mod ") {
            let name = line.split('`').nth(1).unwrap_or("");
            keep = name.ends_with(".dll");
            if keep {
                out.push(format!("Mod {name}"));
            }
        } else if line.ends_with("Contributions") {
            keep = false;
        } else if keep && !line.is_empty() && !line.starts_with("Error loading") {
            out.push(layout_free(line));
        }
    }
    out
}

/// The `* Linker *` module's records of one kind's lines, and its
/// contributions' sizes.
fn linker_records(pdb: &Path) -> (Vec<String>, Vec<u32>) {
    let modules = run(Command::new("llvm-pdbutil")
        .args(["dump", "--modules"])
        .arg(pdb));
    let index = modules
        .lines()
        .filter_map(|l| l.trim().strip_prefix("Mod "))
        .find(|l| l.contains("* Linker *"))
        .and_then(|l| l.split(' ').next()?.parse::<usize>().ok())
        .unwrap();
    let symbols = run(Command::new("llvm-pdbutil")
        .args(["dump", "--symbols", &format!("--modi={index}")])
        .arg(pdb));
    // Each S_COFFGROUP's name, then its length and characteristics.
    let mut groups = Vec::new();
    let mut lines = symbols.lines().map(str::trim).peekable();
    while let Some(line) = lines.next() {
        if line.contains("S_COFFGROUP") {
            let mut group = line.split('`').nth(1).unwrap().to_owned();
            while let Some(next) = lines.next_if(|l| !l.contains(" | S_")) {
                if next.starts_with("length = ") {
                    group.push_str(&format!(" {}", next.split(',').next().unwrap()));
                } else if !next.starts_with("characteristics") && !next.starts_with("Mod ") {
                    group.push_str(&format!(" {next}"));
                }
            }
            if !group.contains("length = 0") {
                groups.push(group);
            }
        }
    }
    groups.sort();
    let contributions = run(Command::new("llvm-pdbutil")
        .args(["dump", "--section-contribs"])
        .arg(pdb));
    let mut sizes: Vec<u32> = contributions
        .lines()
        .filter(|l| l.contains(&format!("| mod = {index},")))
        .filter_map(|l| l.split("size = ").nth(1)?.split(',').next()?.parse().ok())
        .collect();
    sizes.sort_unstable();
    (groups, sizes)
}

/// Like lld-link's, a PDB has modules for import thunks: per DLL, `<dll>`
/// with no stream and `Import:<dll>` with an `S_OBJNAME`, `S_COMPILE3`,
/// `S_THUNK32` and `S_END` per thunk, both naming the import library, the
/// second's first contribution its last thunk.
#[test]
fn pdb_has_lld_links_import_thunk_modules() {
    let Some((_t, bald, lld)) = import_pdbs() else {
        return;
    };
    let modules = import_modules(&bald);
    let text = modules.join("\n");
    for expected in [
        "Mod foo.dll",
        "Mod Import:foo.dll",
        "Mod Import:bar.dll",
        "Mod Import:kernel32.dll",
        "S_THUNK32 [size = 32] `Foo`",
        "S_THUNK32 [size = 32] `Bar`",
        "S_THUNK32 [size = 32] `Tick`",
        "kind = thunk, size = 6, addr = S:O",
        "debug stream: 65535, # files: 0, has ec info: false",
        "SC[???]  | mod = 65535, 65535:0000, size = -1, data crc = 0, reloc crc = 0",
    ] {
        assert!(text.contains(expected), "{expected}:\n{text}");
    }
    if let Some(lld) = lld {
        assert_eq!(modules, import_modules(&lld));
    }
}

/// The linker module has a contribution for each piece of the image the
/// linker made, as lld-link chunks them: import thunks, the import and
/// delay-import tables entry by entry, the delay-load code and its unwind
/// data, the debug directory and record, and base relocation blocks.
#[test]
fn pdb_contributions_cover_linker_made_chunks_like_lld_link() {
    let Some((_t, bald, lld)) = import_pdbs() else {
        return;
    };
    let (_, sizes) = linker_records(&bald);
    // Three thunks, a descriptor per DLL and the null one, delay-load
    // descriptors, the delay resolver and load thunk.
    for (size, count) in [(6, 3), (20, 3), (32, 2), (119, 1), (12, 3)] {
        assert!(
            sizes.iter().filter(|&&s| s == size).count() >= count,
            "{size} x{count}: {sizes:?}"
        );
    }
    if let Some(lld) = lld {
        assert_eq!(sizes, linker_records(&lld).1);
    }
}

/// Each module's name, without its directory.
fn module_names(pdb: &Path) -> Vec<String> {
    run(Command::new("llvm-pdbutil")
        .args(["dump", "--modules"])
        .arg(pdb))
    .lines()
    .filter_map(|line| line.trim().strip_prefix("Mod "))
    .filter_map(|line| line.split('`').nth(1))
    .map(|name| name.rsplit(['/', '\\']).next().unwrap().to_owned())
    .collect()
}

/// The object Bald makes for the command line's directives (here
/// `/delayload`'s `/include:__delayLoadHelper2` and an `/include`) gets no
/// PDB module: lld-link's PDB has only the inputs', the import thunks' and
/// its own.
#[test]
fn pdb_has_no_module_for_the_command_lines_directives() {
    let Some((_t, bald, lld)) = import_pdbs() else {
        return;
    };
    let names = module_names(&bald);
    assert_eq!(names.first().map(String::as_str), Some("a.o"), "{names:?}");
    assert!(
        !names.iter().any(|n| n.contains("<command line>")),
        "{names:?}"
    );
    if let Some(lld) = lld {
        assert_eq!(names, module_names(&lld));
    }
}

/// Each public's name and flags, as `name flags`.
fn publics(pdb: &Path) -> Vec<String> {
    let text = run(Command::new("llvm-pdbutil")
        .args(["dump", "--publics"])
        .arg(pdb));
    let mut out = Vec::new();
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        if let Some(name) = line.split('`').nth(1).filter(|_| line.contains("S_PUB32")) {
            let flags = lines.next().unwrap_or("").split(',').next().unwrap_or("");
            out.push(format!("{name} {flags}"));
        }
    }
    out.sort();
    out
}

/// lld-link names the delay-load code: each DLL's resolver
/// `__tailMerge_<dll>` and each load thunk `__imp___load_<name>`, publics
/// that are no functions, at the code's contributions.
#[test]
fn pdb_publics_name_lld_links_delay_load_code() {
    let Some((_t, bald, lld)) = import_pdbs() else {
        return;
    };
    let delay = |pdb: &Path| -> Vec<String> {
        publics(pdb)
            .into_iter()
            .filter(|p| p.starts_with("__tailMerge_") || p.starts_with("__imp___load_"))
            .collect()
    };
    assert_eq!(
        delay(&bald),
        [
            "__imp___load_Foo flags = none",
            "__tailMerge_foo.dll flags = none"
        ]
    );
    if let Some(lld) = lld {
        assert_eq!(delay(&bald), delay(&lld));
    }
}

/// One section contribution, as llvm-pdbutil prints it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Contribution {
    /// The module's name, without its directory.
    module: String,
    size: i64,
    characteristics: String,
    data_crc: u32,
}

/// The PDB's section contributions, in its order.
fn contributions(pdb: &Path) -> Vec<Contribution> {
    let names = module_names(pdb);
    let text = run(Command::new("llvm-pdbutil")
        .args(["dump", "--section-contribs"])
        .arg(pdb));
    let mut out = Vec::new();
    let mut lines = text.lines().map(str::trim).peekable();
    while let Some(line) = lines.next() {
        let Some(rest) = line.split("| mod = ").nth(1) else {
            continue;
        };
        let field = |key: &str| rest.split(key).nth(1)?.split(',').next();
        let module = rest.split(',').next().unwrap().parse::<usize>().unwrap();
        let mut characteristics = String::new();
        while let Some(next) = lines.next_if(|l| l.starts_with("IMAGE_SCN")) {
            characteristics.push_str(next);
        }
        out.push(Contribution {
            module: names.get(module).cloned().unwrap_or_default(),
            size: field("size = ").unwrap().parse().unwrap(),
            characteristics,
            data_crc: field("data crc = ").unwrap().parse().unwrap(),
        });
    }
    out
}

/// Two objects, one with uninitialized data and one with neither data nor
/// uninitialized data, linked `/debug` by Bald and, where installed,
/// lld-link. Returns the PDBs.
fn data_pdbs() -> Option<(P, std::path::PathBuf, Option<std::path::PathBuf>)> {
    if !tools() || !has("llvm-pdbutil") {
        eprintln!("skipping: LLVM PE tools unavailable");
        return None;
    }
    let t = P::new();
    t.cc(
        "a.c",
        "int g = 3; int z; int other(void);\n\
         int entry(void){ return g + z + other(); }\n",
    );
    t.cc("b.c", "int other(void){ return 1; }\n");
    let link = |mut command: Command, dir: &str| {
        fs::create_dir_all(t.path(dir)).unwrap();
        run(command
            .current_dir(t.dir.path())
            .args([
                "/nodefaultlib",
                "/entry:entry",
                "/subsystem:console",
                "/debug",
            ])
            .args(["a.obj", "b.obj"])
            .arg(format!("/out:{dir}/x.exe")));
        t.path(&format!("{dir}/x.pdb"))
    };
    let bald = link(bald_as_lld_link(t.dir.path()), "bld");
    let lld = Some(link(reference_lld(Flavor::LldLink), "lld"));
    Some((t, bald, lld))
}

/// The objects' contributions, by module, size and characteristics.
fn object_contributions(pdb: &Path) -> Vec<Contribution> {
    let mut out: Vec<Contribution> = contributions(pdb)
        .into_iter()
        .filter(|c| c.module.ends_with(".obj"))
        .collect();
    out.sort();
    out
}

/// Like lld-link, a PDB has a contribution for every section in the image,
/// empty ones included: `b.obj`'s `.data` and `.bss`.
#[test]
fn pdb_contributions_include_empty_sections_like_lld_link() {
    let Some((_t, bald, lld)) = data_pdbs() else {
        return;
    };
    let empty: Vec<String> = object_contributions(&bald)
        .into_iter()
        .filter(|c| c.size == 0)
        .map(|c| format!("{} {}", c.module, c.characteristics))
        .collect();
    assert_eq!(empty.len(), 2, "{empty:?}");
    assert!(empty[0].starts_with("b.obj IMAGE_SCN_CNT_INITIALIZED_DATA"));
    assert!(empty[1].starts_with("b.obj IMAGE_SCN_CNT_UNINITIALIZED_DATA"));
    if let Some(lld) = lld {
        let without_crc = |pdb: &Path| {
            object_contributions(pdb)
                .into_iter()
                .map(|c| Contribution { data_crc: 0, ..c })
                .collect::<Vec<_>>()
        };
        assert_eq!(without_crc(&bald), without_crc(&lld));
    }
}

/// Each input section's contribution carries lld-link's CRC of its bytes
/// in its object (LLVM's JamCRC from 0), 0xFFFFFFFF for uninitialized data
/// and 0 for an empty section; the linker's own have none.
#[test]
fn pdb_contributions_carry_lld_links_data_crcs() {
    let Some((_t, bald, lld)) = data_pdbs() else {
        return;
    };
    let crcs = object_contributions(&bald);
    let code = crcs
        .iter()
        .find(|c| c.module == "a.obj" && c.characteristics.contains("CODE"))
        .unwrap();
    assert!(code.data_crc != 0 && code.data_crc != u32::MAX, "{crcs:?}");
    for c in &crcs {
        if c.characteristics.contains("UNINITIALIZED") {
            assert_eq!(c.data_crc, u32::MAX, "{c:?}");
        } else if c.size == 0 {
            assert_eq!(c.data_crc, 0, "{c:?}");
        }
    }
    assert!(
        contributions(&bald)
            .iter()
            .filter(|c| c.module == "* Linker *")
            .all(|c| c.data_crc == 0)
    );
    if let Some(lld) = lld {
        assert_eq!(crcs, object_contributions(&lld));
    }
}

/// A MinGW program with a constructor, a destructor, both lists referenced
/// and two common symbols, linked `--pdb` as GNU ld (`-m i386pep`) by Bald
/// and, where installed, by ld.lld. Returns the PDBs.
fn mingw_pdbs() -> Option<(P, std::path::PathBuf, Option<std::path::PathBuf>)> {
    if !tools() || !has("llvm-pdbutil") {
        eprintln!("skipping: LLVM PE tools unavailable");
        return None;
    }
    let t = P::new();
    t.cc_flags(
        "x86_64-w64-mingw32",
        "m.c",
        "int common_var; int common_big[64]; static int ran;\n\
         __attribute__((constructor)) static void init(void) { ran = 1; }\n\
         __attribute__((destructor)) static void fini(void) { ran = 2; }\n\
         extern void (*__CTOR_LIST__[])(void); extern void (*__DTOR_LIST__[])(void);\n\
         void entry(void) { common_var = ran + (__CTOR_LIST__[0] != 0)\n\
             + (__DTOR_LIST__[0] != 0); common_big[3] = 1; }\n",
        &["-fcommon", "-g", "-gcodeview"],
    );
    let link = |mut command: Command, dir: &str| {
        fs::create_dir_all(t.path(dir)).unwrap();
        run(command
            .current_dir(t.dir.path())
            .args(["-m", "i386pep", "-e", "entry", "--subsystem", "console"])
            .arg(format!("-o{dir}/x.exe"))
            .arg(format!("--pdb={dir}/x.pdb"))
            .arg("m.obj"));
        t.path(&format!("{dir}/x.pdb"))
    };
    let mut command = Command::new(bald_executable());
    command.arg("--no-fork");
    let bald = link(command, "bld");
    let lld = Some(link(reference_lld(Flavor::LdLld), "lld"));
    Some((t, bald, lld))
}

/// lld's MinGW mode makes the constructor and destructor lists' heads and
/// terminators and each common symbol chunks of its own, which the PDB
/// gives `* Linker *` contributions, as a GNU-style Bald link does.
#[test]
fn mingw_pdb_contributions_cover_list_terminators_and_commons() {
    let Some((_t, bald, lld)) = mingw_pdbs() else {
        return;
    };
    // Each pointer of the lists' ends, and the commons.
    let linker = |pdb: &Path| -> Vec<i64> {
        let mut sizes: Vec<i64> = contributions(pdb)
            .into_iter()
            .filter(|c| c.module == "* Linker *" && matches!(c.size, 4 | 8 | 256))
            .map(|c| c.size)
            .collect();
        sizes.sort_unstable();
        sizes
    };
    assert_eq!(linker(&bald), [4, 8, 8, 8, 8, 256]);
    if let Some(lld) = lld {
        assert_eq!(linker(&bald), linker(&lld));
    }
}

/// As lld-link does, a link of objects with common symbols makes each one
/// a chunk of its own: a `* Linker *` contribution in `.bss`'s group.
#[test]
fn pdb_contributions_cover_common_symbols_like_lld_link() {
    if !tools() || !has("llvm-pdbutil") {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    t.cc_flags(
        "x86_64-pc-windows-msvc",
        "c.c",
        "int common_var; int common_big[64]; static int local_zero;\n\
         int entry(void){ common_big[3] = 1; return common_var + local_zero++; }\n",
        &["-fcommon"],
    );
    let link = |mut command: Command, dir: &str| {
        fs::create_dir_all(t.path(dir)).unwrap();
        run(command
            .current_dir(t.dir.path())
            .args([
                "/nodefaultlib",
                "/entry:entry",
                "/subsystem:console",
                "/debug",
            ])
            .arg(format!("/out:{dir}/x.exe"))
            .arg("c.obj"));
        t.path(&format!("{dir}/x.pdb"))
    };
    let bald = link(bald_as_lld_link(t.dir.path()), "bld");
    // lld-link merges `.bss` into `.data`, so its contributions there have
    // `.data`'s characteristics.
    let commons = |pdb: &Path| -> Vec<i64> {
        let mut sizes: Vec<i64> = contributions(pdb)
            .into_iter()
            .filter(|c| c.module == "* Linker *" && c.characteristics.contains("WRITE"))
            .map(|c| c.size)
            .collect();
        sizes.sort_unstable();
        sizes
    };
    assert_eq!(commons(&bald), [4, 256]);
    // The group spans the object's `.bss` and the commons.
    let (groups, _) = linker_records(&bald);
    let bss = groups.iter().find(|g| g.starts_with(".bss ")).unwrap();
    let length: u32 = bss.split(' ').nth(3).unwrap().parse().unwrap();
    assert!(length >= 4 + 4 + 256, "{groups:?}");
    let lld = link(reference_lld(Flavor::LldLink), "lld");
    assert_eq!(commons(&bald), commons(&lld));
}

/// After each `S_SECTION`, the linker module has an `S_COFFGROUP` per name
/// and characteristics of the input sections in it, and the import table's
/// `.idata$2` to `.idata$7`, spanning their pieces, as lld-link writes them.
#[test]
fn pdb_linker_module_has_lld_links_coff_groups() {
    let Some((_t, bald, lld)) = import_pdbs() else {
        return;
    };
    let (groups, _) = linker_records(&bald);
    let names: Vec<&str> = groups
        .iter()
        .map(|g| g.split(' ').next().unwrap())
        .collect();
    for name in [
        ".text", ".data", ".xdata", ".pdata", ".idata$2", ".idata$4", ".idata$5", ".idata$6",
        ".idata$7",
    ] {
        assert!(names.contains(&name), "{name}: {groups:?}");
    }
    if let Some(lld) = lld {
        assert_eq!(groups, linker_records(&lld).0);
    }
}

/// /RELEASE writes the PE checksum; /Brepro replaces the timestamps with a
/// hash of the image, the same for the same inputs.
#[test]
fn release_checksum_and_brepro_timestamp() {
    let Some(Inputs { t, exe, .. }) = inputs() else {
        return;
    };
    let link = |name: &str, args: &[&str]| {
        let image = t.path(name);
        run(bald_as_lld_link(t.dir.path())
            .args(["/entry:main", "/nodefaultlib"])
            .args(args)
            .arg(format!("/out:{}", image.display()))
            .arg(&exe));
        image
    };
    for args in [
        &["/release"][..],
        &["/release", "/debug"][..],
        &["/release", "/Brepro"][..],
    ] {
        let image = link("release.exe", args);
        let mut bytes = fs::read(&image).unwrap();
        let at = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize + 24 + 64;
        let stored = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        bytes[at..at + 4].fill(0);
        let mut sum = 0u64;
        for pair in bytes.chunks(2) {
            sum += u64::from(pair[0]) | pair.get(1).map_or(0, |&b| u64::from(b) << 8);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(stored, sum as u32 + bytes.len() as u32, "{args:?}");
    }
    assert_eq!(headers(&link("plain.exe", &[])).checksum, 0);

    let first = headers(&link("repro1.exe", &["/Brepro", "/cetcompat"]));
    let second = headers(&link("repro2.exe", &["/Brepro", "/cetcompat"]));
    assert_ne!(first.timestamp, 0);
    assert_eq!(first.timestamp, second.timestamp);
    let directory = readobj(&["--coff-debug-directory"], &t.path("repro1.exe"));
    assert!(
        directory.contains(&format!("{:#X})", first.timestamp).replace("0X", "0x")),
        "debug directory timestamps follow /Brepro:\n{directory}"
    );
    // The directory ends with IMAGE_DEBUG_TYPE_REPRO, saying so, as
    // lld-link's and link.exe's do: also with no other entry.
    let types = |image: &Path| {
        readobj(&["--coff-debug-directory"], image)
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Type: "))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        types(&t.path("repro1.exe")),
        ["ExtendedDLLCharacteristics (0x14)", "Repro (0x10)"]
    );
    assert_eq!(types(&link("repro3.exe", &["/Brepro"])), ["Repro (0x10)"]);
    // The last of /Brepro and /TIMESTAMP wins.
    let stamped = link("stamped.exe", &["/Brepro", "/timestamp:7"]);
    assert_eq!(headers(&stamped).timestamp, 7);
    assert!(types(&stamped).is_empty());
}

/// /FORCE:UNRESOLVED and /FORCE:MULTIPLE turn errors into warnings: an
/// undefined symbol is absolute zero, and the first definition wins, as
/// lld-link links them.
#[test]
fn force_turns_unresolved_and_duplicate_symbols_into_warnings() {
    let Some(Inputs { t, .. }) = inputs() else {
        return;
    };
    let undefined = t.cc(
        "undefined.c",
        "extern int missing(void); extern int missing_data;\n\
         int main(void){ return missing() + missing_data; }\n",
    );
    let first = t.cc("first.c", "int dup(void){ return 1; }\n");
    // Unoptimized, so main calls its own object's (second) definition.
    let second = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "second.c",
        "int dup(void){ return 2; }\nint main(void){ return dup() + 1; }\n",
        &["-O0"],
    );
    let link = |name: &str, args: &[&str], inputs: &[&Path]| {
        let image = t.path(name);
        let output = bald_as_lld_link(t.dir.path())
            .args(["/entry:main", "/nodefaultlib", "/timestamp:0"])
            .args(args)
            .arg(format!("/out:{}", image.display()))
            .args(inputs)
            .output()
            .unwrap();
        (image, output)
    };
    let (_, output) = link("strict.exe", &[], &[&undefined]);
    assert!(!output.status.success());
    for force in ["/force:unresolved", "/force"] {
        let (image, output) = link("unresolved.exe", &[force], &[&undefined]);
        assert_ok(&output);
        let warnings = stderr(&output);
        assert!(
            warnings.contains("undefined symbol `missing`")
                && warnings.contains("undefined symbol `missing_data`"),
            "{warnings}"
        );
        let lld = t.path("unresolved-lld.exe");
        run(reference_lld(Flavor::LldLink)
            .args(["/entry:main", "/nodefaultlib", "/timestamp:0", force])
            .arg(format!("/out:{}", lld.display()))
            .arg(&undefined));
        let code = |image: &Path| pe_section_bytes(image, b".text");
        assert_eq!(code(&image), code(&lld));
    }
    // Unwind data naming a missing personality routine takes it at zero,
    // less the image base, as lld-link writes it.
    let eh = t.cc(
        "eh.cpp",
        "void may_throw();\n\
         extern \"C\" int main(){ try { may_throw(); } catch (...) { return 1; } return 0; }\n",
    );
    let (image, output) = link("eh.exe", &["/force:unresolved"], &[&eh]);
    assert_ok(&output);
    let unwind = readobj(&["--unwind"], &image);
    assert!(unwind.contains("Handler: (0x200000000)"), "{unwind}");
    // /WX makes the warnings fatal.
    let (_, output) = link("fatal.exe", &["/force:unresolved", "/wx"], &[&undefined]);
    assert!(!output.status.success());

    let (_, output) = link("duplicate.exe", &[], &[&first, &second]);
    assert!(stderr(&output).contains("duplicate symbol `dup`"));
    let (image, output) = link("multiple.exe", &["/force:multiple"], &[&first, &second]);
    assert_ok(&output);
    assert!(stderr(&output).contains("duplicate symbol `dup` defined in"));
    // main calls the first definition, at the start of .text.
    let text = pe_section_bytes(&image, b".text");
    let call = text.iter().position(|&byte| byte == 0xe8).unwrap();
    let displacement = i32::from_le_bytes(text[call + 1..call + 5].try_into().unwrap());
    assert_eq!(call as i64 + 5 + i64::from(displacement), 0, "{text:02x?}");

    // Function sections make each definition a COMDAT that may have no
    // duplicates, as MSVC's /Gy does: selection keeps the first copy too.
    let sections = ["-O0", "-ffunction-sections"];
    let target = "x86_64-pc-windows-msvc";
    let first = t.cc_flags(target, "first.c", "int dup(void){ return 1; }\n", &sections);
    let second = t.cc_flags(
        target,
        "second.c",
        "int dup(void){ return 2; }\nint main(void){ return dup() + 1; }\n",
        &sections,
    );
    let (_, output) = link("comdat-duplicate.exe", &[], &[&first, &second]);
    assert!(!output.status.success());
    let (image, output) = link("comdats.exe", &["/force:multiple"], &[&first, &second]);
    assert_ok(&output);
    assert!(stderr(&output).contains("duplicate COMDAT `dup` in"));
    let text = pe_section_bytes(&image, b".text");
    let call = text.iter().position(|&byte| byte == 0xe8).unwrap();
    let displacement = i32::from_le_bytes(text[call + 1..call + 5].try_into().unwrap());
    let callee = (call as i64 + 5 + i64::from(displacement)) as usize;
    // `mov eax, 1`: the first object's body.
    assert_eq!(text[callee..callee + 5], [0xb8, 1, 0, 0, 0], "{text:02x?}");
    // GNU --allow-multiple-definition keeps the first copy, silently.
    let gnu = t.path("gnu.exe");
    let output = bald("main", &gnu)
        .arg("--allow-multiple-definition")
        .args([&first, &second])
        .output()
        .unwrap();
    assert_ok(&output);
    assert!(
        !stderr(&output).contains("duplicate"),
        "{}",
        stderr(&output)
    );
}

/// /WHOLEARCHIVE links every member of a library, whether named alone or
/// as /WHOLEARCHIVE:lib; /START-LIB objects link only when needed.
#[test]
fn wholearchive_and_lazy_objects() {
    let Some(Inputs { t, exe, .. }) = inputs() else {
        return;
    };
    const A: u64 = 0x5151_5151_a1a1_a1a1;
    const B: u64 = 0x5252_5252_b2b2_b2b2;
    let a = t.cc(
        "a.c",
        &format!("unsigned long long marker_a = {A:#x}ull;\n"),
    );
    let b = t.cc(
        "b.c",
        &format!("unsigned long long marker_b = {B:#x}ull;\n"),
    );
    let library = t.llvm_lib("markers.lib", &[&a, &b]);
    let link = |name: &str, args: &[&str]| {
        let image = t.path(name);
        run(bald_as_lld_link(t.dir.path())
            .args(["/entry:main", "/nodefaultlib"])
            .args(args)
            .arg(format!("/out:{}", image.display()))
            .arg(&exe));
        (file_has_u64(&image, A), file_has_u64(&image, B))
    };
    let lib = library.display().to_string();
    assert_eq!(link("plain.exe", &[&lib]), (false, false));
    let whole = format!("/wholearchive:{lib}");
    assert_eq!(link("whole.exe", &[&whole]), (true, true));
    assert_eq!(
        link("whole-all.exe", &["/wholearchive", &lib]),
        (true, true)
    );
    assert_eq!(link("whole-again.exe", &[&lib, &whole]), (true, true));
    // An import library's descriptor members refer to its tables by
    // section symbols nothing defines: linked whole, the link still writes
    // its own import directory.
    if let Some(imports) = t.import_lib("kernel32", &["ExitProcess"]) {
        let imports = imports.display().to_string();
        let args = ["/wholearchive", &lib, &imports];
        assert_eq!(link("whole-imports.exe", &args), (true, true));
    }
    let a_path = a.display().to_string();
    let b_path = b.display().to_string();
    assert_eq!(
        link(
            "lazy.exe",
            &[
                "/start-lib",
                &a_path,
                &b_path,
                "/end-lib",
                "/include:marker_b"
            ]
        ),
        (false, true)
    );
    assert_eq!(link("eager.exe", &[&a_path]), (true, false));
    // GNU --whole-archive reaches PE links too.
    let gnu = t.path("gnu.exe");
    run(bald("main", &gnu)
        .args(["--whole-archive"])
        .arg(&library)
        .arg("--no-whole-archive")
        .arg(&exe));
    assert!(file_has_u64(&gnu, A) && file_has_u64(&gnu, B));
    let error = run_err(
        bald_as_lld_link(t.dir.path())
            .args(["/entry:main", "/end-lib"])
            .arg(format!("/out:{}", t.path("stray.exe").display()))
            .arg(&exe),
    );
    assert!(error.contains("stray /end-lib"), "{error}");
}

/// /ORDER:@file lays COMDAT functions out in the file's order, ahead of the
/// rest, as lld-link does, and warns about names no COMDAT leads.
#[test]
fn order_file_lays_out_listed_comdats_first() {
    let Some(Inputs { t, .. }) = inputs() else {
        return;
    };
    let source = t.path("ordered.c");
    fs::write(
        &source,
        "int fa(void){ return 1; }\nint fb(void){ return 2; }\nint fc(void){ return 3; }\n\
         int main(void){ return fa() + fb() + fc(); }\n",
    )
    .unwrap();
    let object = t.path("ordered.obj");
    run(Command::new("clang")
        .args([
            "--target=x86_64-pc-windows-msvc",
            "-O0",
            "-ffunction-sections",
            "-c",
        ])
        .arg(&source)
        .arg("-o")
        .arg(&object));
    let order = t.path("order.txt");
    fs::write(&order, "fc\nfa\nnot_a_function\n").unwrap();
    let image = t.path("ordered.exe");
    let map = t.path("ordered.map");
    let output = bald_as_lld_link(t.dir.path())
        .args(["/entry:main", "/nodefaultlib"])
        .arg(format!("/order:@{}", order.display()))
        .arg(format!("/out:{}", image.display()))
        .arg(format!("/lldmap:{}", map.display()))
        .arg(&object)
        .output()
        .unwrap();
    assert_ok(&output);
    assert!(stderr(&output).contains("missing symbol: not_a_function"));
    let map = fs::read_to_string(&map).unwrap();
    let address = |name: &str| {
        let line = map
            .lines()
            .find(|line| line.split_whitespace().last() == Some(name))
            .unwrap_or_else(|| panic!("{name} not in map:\n{map}"));
        u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
    };
    assert!(address("fc") < address("fa"));
    assert!(address("fa") < address("fb"));
    assert!(address("fb") < address("main"));
    let error = run_err(
        bald_as_lld_link(t.dir.path())
            .args(["/entry:main", "/order:order.txt"])
            .arg(format!("/out:{}", image.display()))
            .arg(&object),
    );
    assert!(error.contains("'@' missing"), "{error}");
}

/// Options the parser does not know fail as options, not as missing files;
/// absolute paths that exist stay inputs. Options Bald recognises but
/// cannot honour say so by name.
#[test]
fn unknown_and_unsupported_options_fail_by_name() {
    let Some(Inputs { t, exe, .. }) = inputs() else {
        return;
    };
    let link = |extra: &str| {
        bald_as_lld_link(t.dir.path())
            .args(["/entry:main", "/nodefaultlib", extra])
            .arg(format!("/out:{}", t.path("options.exe").display()))
            .arg(&exe)
            .output()
            .unwrap()
    };
    for (option, expected) in [
        ("/bogusoption", "unknown option /bogusoption"),
        (
            "/lldsavetemps:invalid",
            "unknown /lldsavetemps value: invalid",
        ),
        ("/bogus-option:value", "unknown option /bogus-option"),
        (
            "/thinlto-distributor:worker",
            "option /thinlto-distributor is not supported by bald",
        ),
        (
            "/thinlto-index-only",
            "option /thinlto-index-only is not supported by bald",
        ),
        (
            "/thinlto-emit-imports-files",
            "option /thinlto-emit-imports-files is not supported by bald",
        ),
        (
            "/lto-sample-profile:p",
            "option /lto-sample-profile is not supported by bald",
        ),
    ] {
        let output = link(option);
        assert!(!output.status.success(), "{option}");
        assert!(
            stderr(&output).contains(expected),
            "{option}: {}",
            stderr(&output)
        );
    }
    // An existing absolute path is an input, even one shaped like an option.
    let absolute = std::path::absolute(&exe).unwrap();
    assert_ok(
        &bald_as_lld_link(t.dir.path())
            .args(["/entry:main", "/nodefaultlib"])
            .arg(format!("/out:{}", t.path("absolute.exe").display()))
            .arg(&absolute)
            .output()
            .unwrap(),
    );
    // Options lld-link itself ignores are accepted, with lld-link's warning.
    let output = link("/pdbstripped:x.pdb");
    assert_ok(&output);
    assert!(stderr(&output).contains("ignoring /pdbstripped"));
    assert_ok(&link("/debugtype:cv,fixup"));
}

/// /INCLUDEOPTIONAL pulls a symbol only a library defines, /INCLUDEGLOB
/// roots what a pattern matches, /DISCARD-SECTION drops sections by name,
/// and /FUNCTIONPADMIN pads hot-patchable objects as lld-link does.
#[test]
fn include_discard_and_padding_options() {
    let Some(Inputs { t, exe, .. }) = inputs() else {
        return;
    };
    const A: u64 = 0x6161_6161_a1a1_a1a1;
    const B: u64 = 0x6262_6262_b2b2_b2b2;
    let a = t.cc(
        "glob_a.c",
        &format!("unsigned long long wanted_a = {A:#x}ull;\n"),
    );
    let b = t.cc(
        "glob_b.c",
        &format!("unsigned long long other_b = {B:#x}ull;\n"),
    );
    let library = t.llvm_lib("glob.lib", &[&a, &b]);
    let link = |name: &str, args: &[&str], inputs: &[&Path]| {
        let image = t.path(name);
        run(bald_as_lld_link(t.dir.path())
            .args(["/nodefaultlib", "/timestamp:0"])
            .args(args)
            .arg(format!("/out:{}", image.display()))
            .args(inputs));
        image
    };
    let image = link(
        "optional.exe",
        &[
            "/entry:main",
            "/includeoptional:other_b",
            "/includeoptional:nowhere",
        ],
        &[&exe, &library],
    );
    assert!(!file_has_u64(&image, A) && file_has_u64(&image, B));
    let image = link(
        "glob.exe",
        &["/entry:main", "/includeglob:wanted_*"],
        &[&exe, &library],
    );
    assert!(file_has_u64(&image, A) && !file_has_u64(&image, B));

    let sections = t.cc(
        "sections.c",
        "__attribute__((section(\".gone$a\"))) int gone = 5;\nint main(void){ return 0; }\n",
    );
    let image = link("kept.exe", &["/entry:main"], &[&sections]);
    assert!(pe_has_section(&image, b".gone"));
    let image = link(
        "discarded.exe",
        &["/entry:main", "/discard-section:.gone$a"],
        &[&sections],
    );
    assert!(!pe_has_section(&image, b".gone"));
    let referenced = t.cc(
        "referenced.c",
        "__attribute__((section(\".gone\"))) int gone = 5;\nint main(void){ return gone; }\n",
    );
    let error = run_err(
        bald_as_lld_link(t.dir.path())
            .args(["/entry:main", "/nodefaultlib", "/discard-section:.gone"])
            .arg(format!("/out:{}", t.path("referenced.exe").display()))
            .arg(&referenced),
    );
    assert!(error.contains("undefined symbol `gone`"), "{error}");

    let hot = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "hot.c",
        "int a(int x){ return x + 1; }\nint main(void){ return a(41); }\n",
        &["-fms-hotpatch", "-g", "-gcodeview"],
    );
    let plain = link("unpadded.exe", &["/entry:main"], &[&hot]);
    let padded = link(
        "padded.exe",
        &["/entry:main", "/functionpadmin:16"],
        &[&hot],
    );
    let text = pe_section_bytes(&padded, b".text");
    assert_eq!(&text[..16], &[0xcc; 16]);
    assert_eq!(text[16..32], pe_section_bytes(&plain, b".text")[..16]);
    let lld = t.path("padded-lld.exe");
    run(reference_lld(Flavor::LldLink)
        .args(["/entry:main", "/nodefaultlib", "/functionpadmin:16"])
        .arg(format!("/out:{}", lld.display()))
        .arg(&hot));
    assert_eq!(text[..32], pe_section_bytes(&lld, b".text")[..32]);
    // Objects not compiled for hot patching get no padding.
    let image = link(
        "not-hot.exe",
        &["/entry:main", "/functionpadmin:16"],
        &[&exe],
    );
    assert_ne!(pe_section_bytes(&image, b".text")[0], 0xcc);
}

/// A one-resource `.res` file: RCDATA `id`, US English, holding `data`.
fn resource_file(data: &[u8], id: u16) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0, 32, 0, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0];
    out.resize(32, 0);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&32u32.to_le_bytes());
    for value in [0xffff, 10, 0xffff, id] {
        out.extend_from_slice(&u16::to_le_bytes(value));
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    out.extend_from_slice(&0x30u16.to_le_bytes()); // MemoryFlags
    out.extend_from_slice(&0x409u16.to_le_bytes()); // LanguageId
    out.extend_from_slice(&[0; 8]); // Version, Characteristics
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

/// A resource two `.res` files define is lld-link's error, or with
/// /FORCE:MULTIPLERES its warning, the first definition kept.
#[test]
fn force_multipleres_keeps_the_first_duplicate_resource() {
    let Some(Inputs { t, exe, .. }) = inputs() else {
        return;
    };
    fs::write(t.path("first.res"), resource_file(b"first-resource", 1)).unwrap();
    fs::write(t.path("second.res"), resource_file(b"other-resource", 1)).unwrap();
    let link = |args: &[&str]| {
        bald_as_lld_link(t.dir.path())
            .args(["/entry:main", "/nodefaultlib"])
            .args(args)
            .arg(format!("/out:{}", t.path("resources.exe").display()))
            .arg(&exe)
            .arg(t.path("first.res"))
            .arg(t.path("second.res"))
            .output()
            .unwrap()
    };
    let output = link(&[]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("duplicate resource: type RCDATA (ID 10)/name ID 1/language 1033")
    );
    for force in ["/force:multipleres", "/force"] {
        let output = link(&[force]);
        assert_ok(&output);
        assert!(stderr(&output).contains("warning: duplicate resource"));
        let image = fs::read(t.path("resources.exe")).unwrap();
        assert!(contains_bytes(&image, b"first-resource"));
        assert!(!contains_bytes(&image, b"other-resource"));
    }
}

/// Each resource's data starts 8-byte aligned, as cvtres and lld-link place
/// it, whatever the size of the data before it.
#[test]
fn resource_data_is_eight_byte_aligned() {
    let Some(Inputs { t, exe, .. }) = inputs() else {
        return;
    };
    let mut res = resource_file(b"thirteen-byte", 1);
    for (id, data) in [(2u16, &b"five!"[..]), (3, b"abc"), (4, b"0123456789a")] {
        res.extend_from_slice(&resource_file(data, id)[32..]);
    }
    fs::write(t.path("odd.res"), res).unwrap();
    let image = t.path("aligned.exe");
    assert_ok(
        &bald_as_lld_link(t.dir.path())
            .args(["/entry:main", "/nodefaultlib"])
            .arg(format!("/out:{}", image.display()))
            .arg(&exe)
            .arg(t.path("odd.res"))
            .output()
            .unwrap(),
    );
    let dump = readobj(&["--coff-resources"], &image);
    let rvas: Vec<u64> = dump
        .lines()
        .filter_map(|line| line.trim().strip_prefix("DataRVA: "))
        .map(hex)
        .collect();
    assert_eq!(rvas.len(), 4, "{dump}");
    assert!(rvas.iter().all(|rva| rva % 8 == 0), "{dump}");
}

/// /DEPENDENTLOADFLAG fills the load configuration's field, /ALIGNCOMM a
/// common's alignment, /NOIMPLIB drops /IMPLIB, and /WINSYSROOT adds the
/// toolchain's library directories as lld-link derives them.
#[test]
fn load_config_common_implib_and_sysroot_options() {
    let Some(Inputs { t, exe, dll }) = inputs() else {
        return;
    };
    let config = t.cc(
        "config.c",
        "typedef struct { unsigned Size; unsigned char rest[0x140 - 4]; } Config;\n\
         const Config _load_config_used = { sizeof(Config) };\n\
         int main(void){ return 0; }\n",
    );
    let link = |name: &str, args: &[&str], inputs: &[&Path]| {
        let image = t.path(name);
        let output = bald_as_lld_link(t.dir.path())
            .args(["/nodefaultlib"])
            .args(args)
            .arg(format!("/out:{}", image.display()))
            .args(inputs)
            .output()
            .unwrap();
        assert_ok(&output);
        (image, stderr(&output))
    };
    let (image, _) = link(
        "flags.exe",
        &["/entry:main", "/dependentloadflag:0x800"],
        &[&config],
    );
    let dump = readobj(&["--coff-load-config"], &image);
    assert!(dump.contains("DependentLoadFlags: 0x800"), "{dump}");
    let (_, warnings) = link(
        "noconfig.exe",
        &["/entry:main", "/dependentloadflag:0x800"],
        &[&exe],
    );
    assert!(
        warnings.contains("_load_config_used not found"),
        "{warnings}"
    );

    let commons = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "commons.c",
        "int first; int second;\nint main(void){ return first + second; }\n",
        &["-fcommon"],
    );
    // Two 4-byte commons, both 64-byte aligned: the later one starts at 64.
    let bss_size = |args: &[&str]| {
        let mut args = args.to_vec();
        args.insert(0, "/entry:main");
        let (image, _) = link("aligned.exe", &args, &[&commons]);
        let sections = readobj(&["--sections"], &image);
        let bss = sections.split("Name: .data").nth(1).unwrap();
        let size = bss.split("VirtualSize:").nth(1).unwrap();
        hex(size.split_whitespace().next().unwrap())
    };
    assert_eq!(bss_size(&[]), 8);
    assert_eq!(
        bss_size(&["/aligncomm:first,6", "/aligncomm:second,6"]),
        0x44
    );

    let implib = t.path("api.lib");
    link(
        "api.dll",
        &[
            "/dll",
            "/noentry",
            "/export:api",
            &format!("/implib:{}", implib.display()),
        ],
        &[&dll],
    );
    assert!(implib.exists());
    fs::remove_file(&implib).unwrap();
    link(
        "api.dll",
        &[
            "/dll",
            "/noentry",
            "/export:api",
            "/noimplib",
            &format!("/implib:{}", implib.display()),
        ],
        &[&dll],
    );
    assert!(!implib.exists());

    // A library only the sysroot's Windows SDK directory holds.
    let root = t.path("sysroot");
    let sdk = root.join("Windows Kits/10/Lib/10.0.22000.0/um/x64");
    fs::create_dir_all(&sdk).unwrap();
    fs::create_dir_all(root.join("Windows Kits/10/Include/10.0.22000.0")).unwrap();
    fs::create_dir_all(root.join("VC/Tools/MSVC/14.30.1/lib/x64")).unwrap();
    const MARKER: u64 = 0x7171_7171_c3c3_c3c3;
    let member = t.cc(
        "sdk.c",
        &format!("unsigned long long sdk_marker = {MARKER:#x}ull;\n"),
    );
    fs::copy(t.llvm_lib("sdk.lib", &[&member]), sdk.join("sdk.lib")).unwrap();
    let (image, _) = link(
        "sysroot.exe",
        &[
            "/entry:main",
            &format!("/winsysroot:{}", root.display()),
            "/include:sdk_marker",
        ],
        &[&exe, Path::new("sdk.lib")],
    );
    assert!(file_has_u64(&image, MARKER));
}

/// /REPRODUCE writes the reproduction archive and /LINKREPROFULLPATHRSP the
/// inputs' absolute paths, one quoted path a line.
#[test]
fn reproduce_and_full_path_response_files() {
    let Some(Inputs { t, exe, .. }) = inputs() else {
        return;
    };
    let tar = t.path("repro.tar");
    let rsp = t.path("inputs.rsp");
    run(bald_as_lld_link(t.dir.path())
        .args(["/entry:main", "/nodefaultlib"])
        .arg(format!("/reproduce:{}", tar.display()))
        .arg(format!("/linkreprofullpathrsp:{}", rsp.display()))
        .arg(format!("/out:{}", t.path("repro.exe").display()))
        .arg(&exe));
    assert!(contains_bytes(&fs::read(&tar).unwrap(), b"main.obj"));
    let absolute = std::path::absolute(&exe).unwrap();
    assert_eq!(
        fs::read_to_string(&rsp).unwrap(),
        format!("\"{}\"\n", absolute.display())
    );
    let dir = t.path("linkrepro");
    fs::create_dir(&dir).unwrap();
    run(bald_as_lld_link(t.dir.path())
        .args(["/entry:main", "/nodefaultlib"])
        .arg(format!("/linkrepro:{}", dir.display()))
        .arg(format!("/out:{}", t.path("repro.exe").display()))
        .arg(&exe));
    assert!(dir.join("repro.tar").is_file());
}

/// The replay `bald @response.txt` reads an lld-link response file with
/// Windows quoting, so /REPRODUCE quotes for it: GNU quoting would double
/// the backslash in this output name. The replay writes no archive itself.
#[cfg(unix)]
#[test]
fn reproduce_response_replays_with_windows_quoting() {
    let Some(Inputs { t, exe, .. }) = inputs() else {
        return;
    };
    run(bald_as_lld_link(t.dir.path())
        .current_dir(t.dir.path())
        .args(["/entry:main", "/nodefaultlib", r"/out:x\y.exe"])
        .arg("/reproduce:quoted.tar")
        .arg(&exe));
    let unpacked = t.path("unpacked");
    fs::create_dir(&unpacked).unwrap();
    run(Command::new("tar")
        .arg("xf")
        .arg(t.path("quoted.tar"))
        .arg("-C")
        .arg(&unpacked));
    let replay = unpacked.join("quoted");
    run(Command::new(bald_executable())
        .current_dir(&replay)
        .arg("@response.txt"));
    assert_eq!(
        fs::read(t.path(r"x\y.exe")).unwrap(),
        fs::read(replay.join(r"x\y.exe")).unwrap(),
        "the replay is a different image"
    );
    assert!(!replay.join("quoted.tar").exists());
}

/// lld-link 23 links an input named as its output, reading it before the
/// image replaces it; only GNU ld refuses such a link.
#[test]
fn input_named_as_output_is_linked() {
    let Some(Inputs { t, exe, .. }) = inputs() else {
        return;
    };
    let object = fs::read(&exe).unwrap();
    for lld in [false, true] {
        fs::write(t.path("self.obj"), &object).unwrap();
        let mut command = if lld {
            reference_lld(Flavor::LldLink)
        } else {
            bald_as_lld_link(t.dir.path())
        };
        run(command.current_dir(t.dir.path()).args([
            "/entry:main",
            "/nodefaultlib",
            "/out:self.obj",
            "self.obj",
        ]));
        assert_eq!(&fs::read(t.path("self.obj")).unwrap()[..2], b"MZ", "{lld}");
    }
}

/// lld-link replaces an output's symbolic link with the image, as lld-link
/// 18 does, rather than writing the file the link names as GNU ld would.
#[cfg(unix)]
#[test]
fn symbolic_link_output_is_replaced() {
    let Some(Inputs { t, exe, .. }) = inputs() else {
        return;
    };
    fs::write(t.path("target.exe"), b"previous output").unwrap();
    std::os::unix::fs::symlink("target.exe", t.path("link.exe")).unwrap();
    run(bald_as_lld_link(t.dir.path())
        .current_dir(t.dir.path())
        .args(["/entry:main", "/nodefaultlib", "/out:link.exe"])
        .arg(&exe));
    assert!(fs::symlink_metadata(t.path("link.exe")).unwrap().is_file());
    assert_eq!(fs::read(t.path("target.exe")).unwrap(), b"previous output");
}

/// /REPRODUCE is dropped from the response file without an `/out:` too, so
/// the replay writes no archive of itself; it was kept when no `/out:` told
/// the writer the link was lld-link's.
#[cfg(unix)]
#[test]
fn reproduce_without_out_is_not_replayed() {
    let Some(Inputs { t, exe, .. }) = inputs() else {
        return;
    };
    run(bald_as_lld_link(t.dir.path())
        .current_dir(t.dir.path())
        .args(["/entry:main", "/nodefaultlib", "/REPRODUCE:plain.tar"])
        .arg(&exe));
    let unpacked = t.path("unpacked-plain");
    fs::create_dir(&unpacked).unwrap();
    run(Command::new("tar")
        .arg("xf")
        .arg(t.path("plain.tar"))
        .arg("-C")
        .arg(&unpacked));
    let response = fs::read_to_string(unpacked.join("plain/response.txt")).unwrap();
    assert!(
        !response.to_ascii_lowercase().contains("reproduce"),
        "{response}"
    );
}

/// A load configuration whose Size runs past the input section holding it is
/// refused, as lld-link refuses it: the image would hand the loader whatever
/// bytes the layout placed after the structure.
#[test]
fn load_config_larger_than_its_section_is_rejected() {
    if !tools() {
        return;
    }
    let t = P::new();
    // Later data keeps the output section large enough that only the input
    // section's bound catches a Size past the 0x100 bytes present.
    let source = |size: u32| {
        format!(
            ".text\n.globl main\nmain:\n ret\n\
             .section .rdata,\"dr\"\n.globl _load_config_used\n.p2align 3\n\
             _load_config_used:\n .long {size}\n .fill 0xfc, 1, 0\n\
             .section .rdata$z,\"dr\"\n .fill 0x100, 1, 0x55\n"
        )
    };
    for (size, valid) in [(0x100, true), (0x140, false)] {
        let object = t.cc(&format!("config_{size:x}.s"), &source(size));
        let mut command = bald("main", &t.path("config.exe"));
        command.arg(&object);
        if valid {
            run(&mut command);
        } else {
            let error = run_err(&mut command);
            assert!(
                error.contains("larger than its containing section chunk"),
                "{error}"
            );
        }
    }
}

/// /SECTION sets a section's memory attributes outright, as lld-link does:
/// `R` leaves `.data` read-only and `D` drops the readable bit. Code sections
/// carry no initialized-data flag their inputs lack.
#[test]
fn section_option_replaces_memory_attributes() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.cc(
        "data.c",
        "int value = 1;\nint main(void){ return value; }\n",
    );
    let characteristics = |image: &Path, name: &str| {
        let dump = readobj(&["--sections"], image);
        let section = dump
            .split("Section {")
            .find(|section| section.contains(&format!("Name: {name} ")))
            .unwrap_or_else(|| panic!("no {name}:\n{dump}"));
        let value = section
            .split("Characteristics [ (")
            .nth(1)
            .and_then(|rest| rest.split(')').next())
            .unwrap();
        u32::from_str_radix(value.trim_start_matches("0x"), 16).unwrap()
    };
    for (attributes, data) in [
        (None, 0xc000_0040),
        (Some("R"), 0x4000_0040),
        (Some("D"), 0x0200_0040),
        (Some("RWS"), 0xd000_0040),
    ] {
        let image = t.path("section.exe");
        let mut command = bald("main", &image);
        command.arg(&object);
        if let Some(attributes) = attributes {
            command.arg(format!("/section:.data,{attributes}"));
        }
        run(&mut command);
        assert_eq!(characteristics(&image, ".data"), data, "{attributes:?}");
        assert_eq!(characteristics(&image, ".text"), 0x6000_0020);
        let reference = t.path("section_lld.exe");
        let mut command = reference_lld(Flavor::LldLink);
        command
            .args(["/entry:main", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", reference.display()))
            .arg(&object);
        if let Some(attributes) = attributes {
            command.arg(format!("/section:.data,{attributes}"));
        }
        run(&mut command);
        assert_eq!(
            characteristics(&reference, ".data"),
            data,
            "lld {attributes:?}"
        );
    }
}

/// lld-link takes link.exe's options it has no use for and ignores them;
/// MSBuild passes `/ERRORREPORT:PROMPT` and `/TLBID:1` on every link. They
/// change nothing in the image.
#[test]
fn link_exe_compatibility_options_are_ignored() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("m.c", "int mainCRTStartup(void){ return 0; }\n");
    let ignored = [
        "/ERRORREPORT:PROMPT",
        "/TLBID:1",
        "/TLBOUT:x.tlb",
        "/IDLOUT:x.idl",
        "/IGNOREIDL",
        "/LTCG",
        "/LTCG:INCREMENTAL",
        "/LTCGOUT:x.iobj",
        "/ILK:x.ilk",
        "/MAXILKSIZE:1000",
        "/ASSEMBLYDEBUG",
        "/ASSEMBLYDEBUG:DISABLE",
        "/THROWINGNEW",
        "/EDITANDCONTINUE",
        "/FASTFAIL",
        "/KERNEL",
        "/PDBCOMPRESS",
        "/EMITPOGOPHASEINFO",
        "/NOCOFFGRPINFO",
        "/NOEXP",
        "/NOVCFEATURE",
        "/GUARDSYM:x",
    ];
    let mut args = vec!["/subsystem:console"];
    let (plain, _) = link_both(&t, "plain", &args, &object);
    args.extend(ignored);
    let (bald, lld) = link_both(&t, "ignored", &args, &object);
    assert_eq!(Some(bald), lld);
    assert_eq!(bald, plain);
    assert_eq!(
        fs::read(t.path("plain.bald")).unwrap(),
        fs::read(t.path("ignored.bald")).unwrap()
    );
    // As in lld-link, the flags take no value and the others need one.
    for wrong in ["/NOEXP:x", "/ERRORREPORT"] {
        let error = run_err(
            bald_as_lld_link(t.dir.path())
                .args(["/nodefaultlib", "/subsystem:console", wrong])
                .arg(format!("/out:{}", t.path("w.exe").display()))
                .arg(&object),
        );
        assert!(!error.is_empty(), "{wrong} was accepted");
    }
}

/// lld's MinGW driver writes its lld-link command line with dashes
/// (`-lldmingw ... -fat-lto-objects:no -includeoptional:___register_frame_info`);
/// after `-lldmingw` Bald takes them as lld-link options even when run under
/// its own name, so a line copied from `ld.lld -###` links.
#[test]
fn dash_options_after_lldmingw_are_lld_links() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_target(
        "x86_64-w64-mingw32",
        "m.c",
        "int mainCRTStartup(void){ return 42; }\n",
    );
    let image = t.path("m.exe");
    run(Command::new(bald_executable())
        .args([
            "--no-fork",
            "-lldmingw",
            "-entry:mainCRTStartup",
            "-subsystem:console",
            "-fat-lto-objects:no",
            "-includeoptional:___register_frame_info",
            "-auto-import",
            "-opt:noref",
        ])
        .arg(format!("-out:{}", image.display()))
        .arg(&object));
    assert_runs_42(&image);
}

/// lld-link's `/STUB:file`: the file, a DOS program of 64 bytes or more,
/// starts the image, padded to 8 bytes, with e_lfanew set past it whatever
/// it held, as link.exe and lld-link do.
#[test]
fn stub_replaces_the_dos_program() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("m.c", "int mainCRTStartup(void){ return 42; }\n");
    let mut stub = b"MZ".to_vec();
    stub.extend((2u8..105).map(|byte| byte.wrapping_mul(7)));
    fs::write(t.path("stub.bin"), &stub).unwrap();
    let link = |mut command: Command, image: &str, stub: &str| {
        command
            .args(["/nodefaultlib", "/subsystem:console"])
            .arg(format!("/stub:{}", t.path(stub).display()))
            .arg(format!("/out:{}", t.path(image).display()))
            .arg(&object)
            .output()
            .unwrap()
    };
    assert!(
        link(bald_as_lld_link(t.dir.path()), "b.exe", "stub.bin")
            .status
            .success()
    );
    assert!(
        link(reference_lld(Flavor::LldLink), "l.exe", "stub.bin")
            .status
            .success()
    );
    let (bald, lld) = (
        fs::read(t.path("b.exe")).unwrap(),
        fs::read(t.path("l.exe")).unwrap(),
    );
    assert_eq!(bald[0x3c..0x40], 112u32.to_le_bytes());
    assert_eq!(bald[..112], lld[..112]);
    assert_eq!(bald[..0x3c], stub[..0x3c]);
    assert_eq!(bald[112..116], *b"PE\0\0");
    assert_runs_42(&t.path("b.exe"));
    fs::write(t.path("short.bin"), b"MZ short").unwrap();
    fs::write(t.path("bad.bin"), [0x90; 64]).unwrap();
    for (file, message) in [
        (
            "short.bin",
            "/stub: stub must be greater than or equal to 64 bytes",
        ),
        ("bad.bin", "/stub: invalid DOS signature"),
    ] {
        for command in [
            bald_as_lld_link(t.dir.path()),
            reference_lld(Flavor::LldLink),
        ] {
            let output = link(command, "x.exe", file);
            assert!(!output.status.success());
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(message),
                "{file}"
            );
        }
    }
}

/// lld-link's `/print-search-paths`: the working directory, `/libpath`s and
/// then %LIB%, split at `;` on every host (an empty entry is the working
/// directory), as lld-link lists them; lld-link's own Clang resource
/// directories, which Bald does not search, are the only difference.
#[test]
fn print_search_paths_lists_lld_links_order() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("m.c", "int mainCRTStartup(void){ return 0; }\n");
    let listing = |mut command: Command| {
        let output = command
            .args(["/nodefaultlib", "/subsystem:console", "/libpath:/first"])
            .arg("/print-search-paths")
            .arg(format!("/out:{}", t.path("p.exe").display()))
            .arg(&object)
            .env("LIB", "/lib/one;;/lib/two")
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| !line.contains("clang") && !line.contains("rustlib"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let bald = listing(bald_as_lld_link(t.dir.path()));
    assert_eq!(
        bald,
        [
            "Library search paths:",
            "  (cwd)",
            "  /first",
            "  /lib/one",
            "  (cwd)",
            "  /lib/two",
            ""
        ]
    );
    assert_eq!(bald, listing(reference_lld(Flavor::LldLink)));
}

/// lld-link's `/SECTIONLAYOUT:file`: the sections the file names (a name per
/// line, its first word) come first in its order, the rest after them in
/// their own, with lld-link's warning for a name given twice.
#[test]
fn section_layout_orders_output_sections_as_lld_link_does() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc(
        "m.c",
        "int g = 5;\nconst int c = 7;\nint mainCRTStartup(void){ return g + c; }\n",
    );
    fs::write(t.path("layout.txt"), ".data\n.rdata extra words\n\n.data\n").unwrap();
    let sections = |mut command: Command, image: &str| {
        let output = command
            .args(["/nodefaultlib", "/subsystem:console"])
            .arg(format!("/sectionlayout:{}", t.path("layout.txt").display()))
            .arg(format!("/out:{}", t.path(image).display()))
            .arg(&object)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("duplicate section '.data' in section layout file, ignoring")
        );
        readobj(&["--sections"], &t.path(image))
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Name: "))
            .map(|name| name.split_whitespace().next().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let bald = sections(bald_as_lld_link(t.dir.path()), "b.exe");
    assert_eq!(bald[..2], [".data", ".rdata"]);
    assert_eq!(bald, sections(reference_lld(Flavor::LldLink), "l.exe"));
    assert_exits(&t.path("b.exe"), 12);
}

/// Run `image` where a PE runner is, expecting `code`.
fn assert_exits(image: &Path, code: i32) {
    if let Some(mut command) = bald_test_support_pe::pe::pe_command(image) {
        assert_eq!(command.status().unwrap().code(), Some(code));
    }
}

/// lld-link reports every undefined symbol its symbol table holds, also one
/// only a section the link drops names (here IMAGE_SCN_LNK_REMOVE), and
/// `/FORCE:UNRESOLVED` turns that into a warning; GNU-style links, like GNU
/// ld, report only what a kept section refers to.
#[test]
fn undefined_symbols_no_kept_section_uses_are_errors_as_in_lld_link() {
    if !tools() || !has("llvm-mc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let source = t.path("u.s");
    fs::write(
        &source,
        ".text\n.globl mainCRTStartup\nmainCRTStartup: xor %eax, %eax\nret\n\
         .section .remove,\"n\"\n.quad nothere\n",
    )
    .unwrap();
    let object = t.path("u.obj");
    run(Command::new("llvm-mc")
        .args(["-triple", "x86_64-pc-windows-msvc", "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&source));
    let link = |mut command: Command, extra: &[&str]| {
        command
            .args(["/nodefaultlib", "/subsystem:console"])
            .args(extra)
            .arg(format!("/out:{}", t.path("u.exe").display()))
            .arg(&object)
            .output()
            .unwrap()
    };
    for command in [
        bald_as_lld_link(t.dir.path()),
        reference_lld(Flavor::LldLink),
    ] {
        let output = link(command, &[]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("nothere"));
    }
    for command in [
        bald_as_lld_link(t.dir.path()),
        reference_lld(Flavor::LldLink),
    ] {
        let output = link(command, &["/force:unresolved"]);
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("nothere"));
    }
    run(Command::new(bald_executable())
        .args(["--no-fork", "-m", "i386pep", "-e", "mainCRTStartup", "-o"])
        .arg(t.path("g.exe"))
        .arg(&object));
}

/// lld-link reports two weak definitions of a name (GCC's weak externals
/// with different `.weak.<name>.<other>` fallbacks) as a duplicate symbol,
/// a warning under `/FORCE:MULTIPLE`; `-lldmingw` allows them unless
/// `-lld-allow-duplicate-weak:no`.
#[test]
fn duplicate_weak_definitions_follow_lld_allow_duplicate_weak() {
    if !tools() || !has("x86_64-w64-mingw32-gcc") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let compile = |name: &str, source: &str| {
        let path = t.path(name);
        fs::write(t.path(&format!("{name}.c")), source).unwrap();
        run(Command::new("x86_64-w64-mingw32-gcc")
            .arg("-c")
            .arg(t.path(&format!("{name}.c")))
            .arg("-o")
            .arg(&path));
        path
    };
    let a = compile(
        "a.o",
        "__attribute__((weak)) int f(void){ return 42; }\nint mainCRTStartup(void){ return f(); }\n",
    );
    let b = compile(
        "b.o",
        "__attribute__((weak)) int f(void){ return 2; }\nint other(void){ return 3; }\n",
    );
    let link = |mut command: Command, options: &[&str]| {
        command
            .args([
                "/subsystem:console",
                "/entry:mainCRTStartup",
                "/nodefaultlib",
            ])
            .args(options)
            .arg(format!("/out:{}", t.path("w.exe").display()))
            .args([&a, &b])
            .output()
            .unwrap()
    };
    for (options, ok, warns) in [
        (&[][..], false, true),
        (&["/force:multiple"], true, true),
        (&["-lldmingw"], true, false),
        (&["-lldmingw", "-lld-allow-duplicate-weak:no"], false, true),
        (&["/lld-allow-duplicate-weak"], true, false),
    ] {
        for (linker, command) in [
            ("bald", bald_as_lld_link(t.dir.path())),
            ("lld", reference_lld(Flavor::LldLink)),
        ] {
            let output = link(command, options);
            assert_eq!(output.status.success(), ok, "{linker} {options:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                stderr.contains("duplicate symbol: f\n>>> defined at"),
                warns,
                "{linker} {options:?}: {stderr}"
            );
        }
    }
}

/// lld-link's `/PDBSTREAM:name=file`: the PDB holds a stream of that name
/// with the file's bytes; a file that cannot be read is skipped with
/// lld-link's warning.
#[test]
fn pdbstream_adds_a_named_stream() {
    if !tools() || !has("llvm-pdbutil") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc("m.c", "int mainCRTStartup(void){ return 0; }\n");
    fs::write(t.path("s.txt"), b"hello stream\n").unwrap();
    let pdb = t.path("m.pdb");
    let output = bald_as_lld_link(t.dir.path())
        .args(["/nodefaultlib", "/subsystem:console", "/debug"])
        .arg(format!("/pdb:{}", pdb.display()))
        .arg(format!("/pdbstream:mystream={}", t.path("s.txt").display()))
        .arg(format!(
            "/pdbstream:other={}",
            t.path("missing.txt").display()
        ))
        .arg(format!("/out:{}", t.path("m.exe").display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(stderr(&output).contains("Cannot open input file:"));
    run(Command::new("llvm-pdbutil")
        .args(["export", "-stream=mystream"])
        .arg(format!("-out={}", t.path("out.bin").display()))
        .arg(&pdb));
    assert_eq!(fs::read(t.path("out.bin")).unwrap(), b"hello stream\n");
}

/// lld-link's `/PRINT-SYMBOL-ORDER:file`: the call-graph sort's order of the
/// profiled sections' COMDAT symbols, as lld-link writes it; nothing without
/// a profile.
#[test]
fn print_symbol_order_lists_the_call_graph_order() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let object = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "cg.c",
        "int a(void){ return 1; }\nint b(void){ return 2; }\nint c(void){ return 3; }\n\
         static int d(void){ return 4; }\nint e(void){ return d(); }\n\
         int mainCRTStartup(void){ return a() + b() + c() + e(); }\n",
        &["-O0", "-ffunction-sections"],
    );
    fs::write(t.path("cg.txt"), "mainCRTStartup c 100\nc a 50\nb e 30\n").unwrap();
    let order = |mut command: Command, file: &str, profile: bool| {
        let path = t.path(file);
        if profile {
            command.arg(format!(
                "/call-graph-ordering-file:{}",
                t.path("cg.txt").display()
            ));
        }
        run(command
            .args(["/nodefaultlib", "/subsystem:console"])
            .arg(format!("/print-symbol-order:{}", path.display()))
            .arg(format!("/out:{}", t.path("cg.exe").display()))
            .arg(&object));
        fs::read_to_string(path).ok()
    };
    let bald = order(bald_as_lld_link(t.dir.path()), "b.txt", true);
    assert_eq!(bald.as_deref(), Some("mainCRTStartup\nc\na\nb\ne\n"));
    assert_eq!(bald, order(reference_lld(Flavor::LldLink), "l.txt", true));
    assert_eq!(
        order(bald_as_lld_link(t.dir.path()), "none.txt", false),
        None
    );
}

#[test]
fn vfs_overlays_resolve_inputs_and_default_libraries_as_lld_link_does() {
    if !tools() {
        return;
    }
    let t = P::new();
    let main = t.cc(
        "overlay-main.c",
        "int answer(void); int entry(void){return answer();}\n",
    );
    let member = t.cc("overlay-member.c", "int answer(void){return 42;}\n");
    let actual = t.path("actual");
    fs::create_dir(&actual).unwrap();
    let archive = actual.join("hidden.lib");
    run(Command::new("llvm-ar")
        .arg("rcs")
        .arg(&archive)
        .arg(&member));
    let virtual_dir = t.path("virtual-sdk");
    let directory = virtual_dir.display();
    let overlay_file = t.path("overlay.yaml");
    let definitions = [
        format!("version: 0\nroots:\n - type: directory\n   name: '{directory}'\n   contents:\n    - type: file\n      name: redir.lib\n      external-contents: '{}'\n", archive.display()),
        format!("{{'version': 0, 'case-sensitive': false, 'roots': [{{'type': 'file', 'name': '{directory}/REDIR.LIB', 'external-contents': '{}'}}]}}", archive.display()),
        format!("version: 0\nroots: [{{type: directory-remap, name: '{directory}', external-contents: '{}'}}]\n", actual.display()),
        "version: 0\nroot-relative: overlay-dir\noverlay-relative: true\nroots: [{type: file, name: virtual-sdk/redir.lib, external-contents: actual/hidden.lib}]\n".to_owned(),
    ];
    for (index, yaml) in definitions.iter().enumerate() {
        fs::write(&overlay_file, yaml).unwrap();
        let library = if index == 2 { "hidden" } else { "redir" };
        for reference in [false, true] {
            let image = t.path(&format!("overlay-{index}-{reference}.exe"));
            let mut command = if reference {
                reference_lld(Flavor::LldLink)
            } else {
                bald_as_lld_link(t.dir.path())
            };
            run(command
                .args(["/entry:entry", "/subsystem:console"])
                .arg(&main)
                .arg(format!("/defaultlib:{library}"))
                .arg(format!("/libpath:{directory}"))
                .arg(format!("/vfsoverlay:{}", overlay_file.display()))
                .arg(format!("/out:{}", image.display())));
            assert_runs_42(&image);
        }
    }
    // A changed YAML mapping must invalidate an otherwise unchanged link.
    let alternate = t.cc("overlay-alternate.c", "int answer(void){return 7;}\n");
    let alternate_archive = actual.join("alternate.lib");
    run(Command::new("llvm-ar")
        .arg("rcs")
        .arg(&alternate_archive)
        .arg(&alternate));
    let image = t.path("overlay-cache.exe");
    let mut cached = bald_as_lld_link(t.dir.path());
    cached
        .args(["/entry:entry", "/defaultlib:redir", "/subsystem:console"])
        .arg(&main)
        .arg(format!("/libpath:{directory}"))
        .arg(format!("/vfsoverlay:{}", overlay_file.display()))
        .arg(format!("/out:{}", image.display()));
    fs::write(&overlay_file, format!("version: 0\nroots: [{{type: file, name: '{directory}/redir.lib', external-contents: '{}'}}]\n", alternate_archive.display())).unwrap();
    run(&mut cached);
    let before = pe_section_bytes(&image, b".text");
    fs::write(&overlay_file, &definitions[0]).unwrap();
    run(&mut cached);
    assert_runs_42(&image);
    assert_ne!(before, pe_section_bytes(&image, b".text"));

    // LLVM status with use-external-names:false reports the virtual path,
    // which lld-link's ordinary file opening cannot read here.
    fs::write(&overlay_file, format!("version: 0\nuse-external-names: false\nroots: [{{type: file, name: '{directory}/redir.lib', external-contents: '{}'}}]\n", archive.display())).unwrap();
    for reference in [false, true] {
        let mut command = if reference {
            reference_lld(Flavor::LldLink)
        } else {
            bald_as_lld_link(t.dir.path())
        };
        let result = command
            .args(["/entry:entry", "/defaultlib:redir"])
            .arg(&main)
            .arg(format!("/libpath:{directory}"))
            .arg(format!("/vfsoverlay:{}", overlay_file.display()))
            .arg(format!("/out:{}", t.path("not-written.exe").display()))
            .output()
            .unwrap();
        assert!(!result.status.success(), "{result:?}");
    }
    // Only the virtual input is named, so format and machine detection must
    // wait until the overlay has resolved it.
    let virtual_main = virtual_dir.join("entry.obj");
    fs::write(&overlay_file, format!("version: 0\nroots: [{{type: file, name: '{}', external-contents: '{}'}}, {{type: file, name: '{directory}/redir.lib', external-contents: '{}'}}]\n", virtual_main.display(), main.display(), archive.display())).unwrap();
    for reference in [false, true] {
        let image = t.path(&format!("virtual-input-{reference}.exe"));
        let mut command = if reference {
            reference_lld(Flavor::LldLink)
        } else {
            bald_as_lld_link(t.dir.path())
        };
        run(command
            .args(["/entry:entry", "/defaultlib:redir", "/subsystem:console"])
            .arg(&virtual_main)
            .arg(format!("/libpath:{directory}"))
            .arg(format!("/vfsoverlay:{}", overlay_file.display()))
            .arg(format!("/out:{}", image.display())));
        assert_runs_42(&image);
    }
}

/// Section layout records use byte identities, including non-UTF-8, while
/// LLVM's ASCII padding and literal-space suffix rules remain unchanged.
#[test]
fn section_layout_byte_identities_match_lld_after_file_edits() {
    if !tools() {
        return;
    }
    let t = P::new();
    let source = t.path("layout-bytes.s");
    fs::write(&source, ".section .text,\"xr\"\n.globl entry\nentry: ret\n.section .foo,\"dr\"\n.long 11\n.section .bar,\"dr\"\n.long 22\n").unwrap();
    let object = t.path("layout-bytes.obj");
    run(Command::new("clang")
        .args(["--target=x86_64-pc-windows-msvc", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&object));
    let mut cases = Vec::new();
    for padding in ["\u{a0}", "\u{2003}", "\u{3000}", "\u{85}"] {
        cases.push(format!("{padding}.bar\n.foo\n").into_bytes());
        cases.push(format!(".bar{padding}\n.foo\n").into_bytes());
    }
    cases.push(b".bar\xff\n.foo\n".to_vec());
    for padding in [b" ".as_slice(), b"\t", b"\x0b", b"\x0c", b"\r", b""] {
        cases.push([padding, b".bar", padding, b"\n.foo\n"].concat());
    }
    cases.extend([
        b".bar suffix\n.foo\n".to_vec(),
        b".bar\tsuffix\n.foo\n".to_vec(),
        b".bar\n.bar\n.foo\n".to_vec(),
    ]);
    let layout_path = t.path("edited.layout");
    let section_records = |image: &Path| {
        let bytes = fs::read(image).unwrap();
        let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
        let u32_at = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let pe = u32_at(0x3c);
        let start = pe + 24 + u16_at(pe + 20);
        (0..u16_at(pe + 6))
            .map(|index| {
                let at = start + index * 40;
                let name = bytes[at..at + 8].to_vec();
                let size = u32_at(at + 8);
                let rva = u32_at(at + 12);
                let raw = u32_at(at + 20);
                (name, rva, bytes[raw..raw + size].to_vec())
            })
            .collect::<Vec<_>>()
    };
    // Every link reuses the paths, exercising fresh reads after layout edits.
    for contents in cases {
        fs::write(&layout_path, &contents).unwrap();
        let link = |mut command: Command, filename| {
            let image = t.path(filename);
            let output = command
                .args([
                    "/entry:entry",
                    "/subsystem:console",
                    "/nodefaultlib",
                    "/opt:noref",
                ])
                .arg(&object)
                .arg(format!("/sectionlayout:{}", layout_path.display()))
                .arg(format!("/out:{}", image.display()))
                .output()
                .unwrap();
            assert_ok(&output);
            let warning = stderr(&output).contains("duplicate section '.bar'");
            (section_records(&image), warning)
        };
        assert_eq!(
            link(bald_as_lld_link(t.dir.path()), "layout-bald.exe"),
            link(reference_lld(Flavor::LldLink), "layout-lld.exe"),
            "layout {contents:?}"
        );
    }
}

/// Check the tight group bounds in this image's own retained layout, including
/// zero-size input anchors. A compact fresh layout can have a different extent.
fn common_group_metadata(pdb: &Path, bytes: u32) -> String {
    let coordinate = |text: &str| {
        let (section, offset) = text.trim().split_once(':').unwrap();
        (
            section.parse::<u16>().unwrap(),
            offset.parse::<u32>().unwrap(),
        )
    };
    let text = run(Command::new("llvm-pdbutil")
        .args(["dump", "--symbols", "--section-contribs", "--publics"])
        .arg(pdb));
    let lines: Vec<_> = text.lines().map(str::trim).collect();
    let group_at = lines
        .iter()
        .position(|line| line.contains("S_COFFGROUP") && line.contains("`.bss`"))
        .unwrap();
    let details = lines[group_at + 1];
    let group_size: u32 = details
        .split("length = ")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let (section, start) = coordinate(details.split("addr = ").nth(1).unwrap());
    let public_at = lines
        .iter()
        .position(|line| line.contains("S_PUB32") && line.contains("`common`"))
        .unwrap();
    let common = coordinate(lines[public_at + 1].split("addr = ").nth(1).unwrap());
    assert_eq!(common.0, section);
    let mut bounds = (common.1, common.1 + bytes);
    let contributions = text.split("Section Contributions").nth(1).unwrap();
    let mut lines = contributions.lines().map(str::trim).peekable();
    let mut common_contributions = 0;
    while let Some(line) = lines.next() {
        let Some(rest) = line.split("| mod = ").nth(1) else {
            continue;
        };
        let (at_section, at) = coordinate(rest.split(',').nth(1).unwrap());
        let size: u32 = rest
            .split("size = ")
            .nth(1)
            .unwrap()
            .split(',')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let mut uninitialized = false;
        while let Some(next) = lines.next_if(|line| line.starts_with("IMAGE_SCN")) {
            uninitialized |= next.contains("UNINITIALIZED");
        }
        if at_section == section {
            if uninitialized {
                bounds.0 = bounds.0.min(at);
                bounds.1 = bounds.1.max(at + size);
            }
            common_contributions += usize::from((at, size) == (common.1, bytes));
        }
    }
    assert_eq!(common_contributions, 1, "{text}");
    assert_eq!((start, start + group_size), bounds, "{text}");
    let groups = linker_records(pdb).0;
    let bss = groups
        .iter()
        .find(|group| group.starts_with(".bss "))
        .unwrap();
    let fields: Vec<_> = bss.split_whitespace().collect();
    std::iter::once(fields[0])
        .chain(fields[4..].iter().copied())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Common chunks keep their BSS group identity after default/user merges,
/// including when a cached link replaces their contribution during growth.
#[test]
fn merged_common_pdb_groups_match_lld_after_incremental_growth() {
    if !tools() || !has("llvm-pdbutil") || !has("llvm-dlltool") {
        return;
    }
    for extra_merge in [None, Some("/merge:.data=.rdata")] {
        let t = P::new();
        fs::write(
            t.path("provider.def"),
            "LIBRARY provider.dll\nEXPORTS\ncommon DATA\n",
        )
        .unwrap();
        run(Command::new("llvm-dlltool")
            .args(["-m", "i386:x86-64", "-d"])
            .arg(t.path("provider.def"))
            .arg("-l")
            .arg(t.path("provider.lib")));
        t.cc_flags(
            "x86_64-pc-windows-msvc",
            "anchor.c",
            "char anchor[65536]={1};",
            &[],
        );
        let link = |mut command: Command, directory: &str, cached: bool| {
            fs::create_dir_all(t.path(directory)).unwrap();
            command.current_dir(t.dir.path()).args([
                "/nodefaultlib",
                "/entry:entry",
                "/subsystem:console",
                "/debug:full",
                "/incremental",
                "/opt:noref",
                "--stats",
                "--enable-auto-import",
            ]);
            if let Some(merge) = extra_merge {
                command.arg(merge);
            }
            let result = command
                .arg(format!("/out:{directory}/x.exe"))
                .args(["common.obj", "anchor.obj", "provider.lib"])
                .env(
                    "BALD_CACHE",
                    if cached {
                        t.path("cache")
                    } else {
                        std::path::PathBuf::from("0")
                    },
                )
                .output()
                .unwrap();
            assert_ok(&result);
            (t.path(&format!("{directory}/x.pdb")), stderr(&result))
        };
        for count in [4, 8, 16] {
            t.cc_flags("x86_64-pc-windows-msvc", "common.c", &format!(
                "int common[{count}]; extern char anchor[]; int entry(void){{return common[0]+anchor[0];}}"), &["-fcommon"]);
            let (cached, stats) = link(bald_as_lld_link(t.dir.path()), "bld", true);
            let (fresh, _) = link(bald_as_lld_link(t.dir.path()), "new", false);
            let mut reference = reference_lld(Flavor::LldLink);
            reference.current_dir(t.dir.path()).args([
                "/nodefaultlib",
                "/entry:entry",
                "/subsystem:console",
                "/debug:full",
                "/opt:noref",
            ]);
            if let Some(merge) = extra_merge {
                reference.arg(merge);
            }
            run(reference
                .arg("/out:ref.exe")
                .args(["common.obj", "anchor.obj", "provider.lib"]));
            let actual = common_group_metadata(&cached, count * 4);
            assert_eq!(actual, common_group_metadata(&fresh, count * 4));
            assert_eq!(actual, common_group_metadata(&t.path("ref.pdb"), count * 4));
            assert!(actual.contains("uninitialized"), "{actual}");
            if count != 4 {
                assert!(
                    stats.contains("patch-link"),
                    "{extra_merge:?} {count}: {stats}"
                );
            }
        }
    }
}
