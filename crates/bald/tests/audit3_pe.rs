//! Round-3 PE/COFF parity audit: GNU ld 2.44 (MinGW) and LLD 23 (ld.lld MinGW mode) divergences.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, header_field, run};
use std::path::{Path, PathBuf};
use std::process::Command;

const TRIPLE: &str = "x86_64-w64-windows-gnu";

/// A freestanding x86-64 object: an entry returning 42, a constructor in
/// `.CRT$XCU` and `.ctors`, and some `.data`.
const CTOR_OBJECT: &str = r#"
	.text
	.globl entry
entry:
	movl $42, %eax
	retq
init:
	retq
	.section .CRT$XCU,"dr"
	.quad init
	.section .ctors,"dw"
	.quad init
	.data
	.globl v
v:
	.long 1
"#;

fn tools() -> bool {
    if !has("llvm-mc") || !has("llvm-readobj") || !has("llvm-nm") {
        eprintln!("skipping: llvm-mc, llvm-readobj or llvm-nm missing");
        return false;
    }
    true
}

/// bald in its GNU ld PE personality (`-m i386pep`).
fn bald_gnu(out: &Path, inputs: &[&Path]) {
    run(Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "-m", "i386pep", "-e", "entry", "-o"])
        .arg(out)
        .args(inputs));
}

/// Section names (long names resolved) of an image, in header order.
fn section_names(image: &Path) -> Vec<String> {
    let out = Command::new("llvm-readobj").arg("--sections").arg(image).output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(|name| name.split(' ').next().unwrap().to_string())
        .collect()
}

/// `(address, kind, name)` rows of `llvm-nm`.
fn nm(image: &Path) -> Vec<(String, String, String)> {
    let out = Command::new("llvm-nm").arg(image).output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            Some((words.next()?.to_string(), words.next()?.to_string(), words.next()?.to_string()))
        })
        .collect()
}

/// Severity: wrong-output.
/// GNU ld 2.44's default `i386pep`/`i386pe` script places the constructor
/// tables (`.ctors`/`.dtors` with `___CTOR_LIST__`/`___DTOR_LIST__`) and the
/// whole `.CRT$X*` family (with the `___crt_x?_start__`/`_end__` markers)
/// inside the read-only `.rdata` output section, right after
/// `.rdata_runtime_pseudo_reloc`, and no longer defines
/// `__rt_psrelocs_size` (2.42's script had a separate writable `.CRT`
/// section, put the ctor lists in `.text` and defined the size). bald's GNU
/// personality still emits separate `.CRT`, `.ctors` and `.dtors` output
/// sections (the latter two writable, as in a MinGW C++ program) and defines
/// the absolute `__rt_psrelocs_size`; without pseudo-relocations it also puts
/// `__rt_psrelocs_start`/`__RUNTIME_PSEUDO_RELOC_LIST__` at the start of
/// `.text` rather than in `.rdata`. Consumers see extra section headers,
/// writable CRT/constructor tables that GNU 2.44 makes read-only, and a
/// symbol (`__rt_psrelocs_size`) GNU 2.44 no longer provides.
#[test]
fn gnu_pe_default_script_places_crt_and_ctor_tables_in_rdata() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("ctors", TRIPLE, CTOR_OBJECT);
    let image = t.path("ctors.exe");
    bald_gnu(&image, &[&object]);
    let sections = section_names(&image);
    for stale in [".CRT", ".ctors", ".dtors"] {
        assert!(
            !sections.iter().any(|name| name == stale),
            "GNU ld 2.44 merges {stale} into .rdata; bald's sections: {sections:?}"
        );
    }
    let symbols = nm(&image);
    let kind = |wanted: &str| symbols.iter().find(|(_, _, name)| name == wanted).map(|(_, kind, _)| kind.clone());
    assert_eq!(kind("___crt_xc_start__").as_deref(), Some("R"), "{symbols:?}");
    assert_eq!(kind("__rt_psrelocs_start").as_deref(), Some("R"), "GNU ld 2.44 defines it in .rdata: {symbols:?}");
    assert_eq!(kind("__rt_psrelocs_size"), None, "GNU ld 2.44's script no longer defines __rt_psrelocs_size");
}

/// Severity: wrong-output.
/// GNU ld writes its own version into the optional header's
/// MajorLinkerVersion/MinorLinkerVersion (2.44 writes 2 and 44; 2.42 wrote
/// 2 and 41), for every PE image it links (x86-64 and i386, executables and
/// DLLs). bald's GNU personality writes LLD's 14.0
/// (`bald-pe-write-headers` hard-codes 14), so tools that identify the
/// toolchain from the header see an MSVC/LLD-made image.
#[test]
fn gnu_pe_linker_version_names_gnu_ld() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("version", TRIPLE, CTOR_OBJECT);
    let image = t.path("version.exe");
    bald_gnu(&image, &[&object]);
    assert_eq!(
        (header_field(&image, "MajorLinkerVersion"), header_field(&image, "MinorLinkerVersion")),
        ("2".to_string(), "44".to_string())
    );
}

/// Severity: wrong-output.
/// GNU ld 2.44's optional-header SizeOfInitializedData sums only the
/// loadable initialized-data sections: debug sections (`.debug_*`, kept as
/// discardable sections at the end of the image) do not count, so an image
/// with or without DWARF reports the same value (1024 for both objects
/// below). bald's GNU personality adds every `.debug_*` section's raw size
/// (here 512 without the 5000-byte `.debug_info`, 5632 with it; in a `-g`
/// MinGW C++ program 182272 against GNU's 11264).
#[test]
fn gnu_pe_size_of_initialized_data_excludes_debug_sections() {
    if !tools() {
        return;
    }
    let t = P::new();
    let body = "\t.text\n\t.globl entry\nentry:\n\tmovl $42, %eax\n\tretq\n\t.data\nv:\t.long 1\n";
    let plain = t.assemble("plain", TRIPLE, body);
    let debug = t.assemble("debug", TRIPLE, &format!("{body}\t.section .debug_info,\"dr\"\n\t.fill 5000,1,7\n"));
    let size = |object: &Path, name: &str| {
        let image = t.path(name);
        bald_gnu(&image, &[object]);
        assert!(section_names(&image).iter().any(|name| name == ".debug_info") == (name == "debug.exe"));
        header_field(&image, "SizeOfInitializedData")
    };
    assert_eq!(size(&debug, "debug.exe"), size(&plain, "plain.exe"));
}

/// bald symlinked under `name`, as compiler drivers run it.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    link
}

/// Severity: wrong-output.
/// ld.lld's MinGW driver turns on a build ID by default and, in MinGW mode,
/// LLD 23 (as 18 did) puts the debug directory and its CodeView record into
/// a section of its own named `.buildid` (lld's `debugInfoSec = mingw ?
/// buildidSec : rdataSec`), for `-m i386pep`, `i386pe` and `arm64pe`, with or
/// without `--build-id` or `--pdb`. bald run as `ld.lld` writes the
/// directory into `.rdata` instead (its GNU personality, like GNU ld, does
/// use `.buildid`), so the image lacks the `.buildid` section header that
/// tools stripping or locating the build ID look for.
#[test]
fn ld_lld_mingw_debug_directory_lives_in_buildid_section() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble("buildid", TRIPLE, CTOR_OBJECT);
    let reference = reference_lld_path(Flavor::LdLld);
    let ld_lld = bald_as(t.dir.path(), "ld.lld");
    let mut images = Vec::new();
    for (linker, out) in [(reference.as_path(), "ref.exe"), (ld_lld.as_path(), "bald.exe")] {
        let image = t.path(out);
        run(Command::new(linker)
            .env("BALD_CACHE", "0")
            .args(["-m", "i386pep", "-e", "entry", "-o"])
            .arg(&image)
            .arg(&object));
        images.push(section_names(&image).contains(&".buildid".to_string()));
    }
    assert_eq!(images, [true, true], "LLD 23 writes a .buildid section in MinGW mode");
}

/// Severity: wrong-output.
/// LLD 23 (lld-link and ld.lld's MinGW mode alike) takes the optional
/// header's BaseOfCode and SizeOfCode from the output section named `.text`
/// alone (its writer looks `.text` up by name): other code sections do not
/// count, and an image without a `.text` (`/MERGE:.text=mycode`) gets 0 and
/// 0. bald's LLD personalities sum every code section (512 + 1024 here) and
/// fall back to the first code section, as GNU ld does, so the header fields
/// differ from LLD's whenever code lives outside `.text`.
#[test]
fn lld_size_of_code_counts_only_the_text_section() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble(
        "code",
        "x86_64-pc-windows-msvc",
        "\t.text\n\t.globl entry\nentry:\n\tmovl $7, %eax\n\tretq\n\t.section mycode,\"xr\"\n\t.globl other\nother:\n\t.fill 600,1,0x90\n\tretq\n",
    );
    let fields = |linker: &Path, out: &str, extra: &[&str]| {
        let image = t.path(out);
        run(Command::new(linker)
            .env("BALD_CACHE", "0")
            .args(["/entry:entry", "/subsystem:console", "/nodefaultlib"])
            .arg(format!("/out:{}", image.display()))
            .args(extra)
            .arg(&object));
        (header_field(&image, "SizeOfCode"), header_field(&image, "BaseOfCode"))
    };
    let reference = reference_lld_path(Flavor::LldLink);
    let lld_link = bald_as(t.dir.path(), "lld-link");
    for (index, extra) in [&[][..], &["/merge:.text=mycode"][..]].into_iter().enumerate() {
        assert_eq!(
            fields(&lld_link, &format!("bald{index}.exe"), extra),
            fields(&reference, &format!("ref{index}.exe"), extra),
            "{extra:?}"
        );
    }
}
