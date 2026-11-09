//! Round-34 audit (round 3) of bald's GNU ld PE personality (`-m i386pep`,
//! `-m i386pe`) and the ld.lld MinGW driver against GNU ld 2.42
//! (`x86_64-w64-mingw32-ld` / `i686-w64-mingw32-ld`, binutils
//! 2.41.90.20240122) and LLD 23, found by differential comparison of image
//! structure and bytes. Expected values were taken from the reference
//! linkers' output for the same inputs.
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, has, tools};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The MinGW binutils the inputs are made with (GNU-style import libraries
/// come from `dlltool`, objects from `as`).
fn mingw() -> bool {
    tools()
        && ["x86_64-w64-mingw32-as", "x86_64-w64-mingw32-dlltool", "i686-w64-mingw32-as", "i686-w64-mingw32-dlltool"]
            .iter()
            .all(|tool| has(tool))
}

fn x64(arch: &str) -> bool {
    arch == "x86_64"
}

/// Assemble `source` with `<arch>-w64-mingw32-as` into `<name>.o`.
fn gas(t: &P, arch: &str, name: &str, source: &str) -> PathBuf {
    let path = t.path(&format!("{name}.s"));
    std::fs::write(&path, source).unwrap();
    let object = t.path(&format!("{name}.o"));
    let output = Command::new(format!("{arch}-w64-mingw32-as")).arg(&path).arg("-o").arg(&object).output().unwrap();
    assert!(output.status.success(), "as: {}", String::from_utf8_lossy(&output.stderr));
    object
}

/// A GNU-style (dlltool) import library `lib<name>.a` for `<name>.dll`.
fn dlltool(t: &P, arch: &str, name: &str, exports: &[&str]) -> PathBuf {
    let def = t.path(&format!("{name}.def"));
    std::fs::write(&def, format!("LIBRARY {name}.dll\nEXPORTS\n{}\n", exports.join("\n"))).unwrap();
    let lib = t.path(&format!("lib{name}.a"));
    let output =
        Command::new(format!("{arch}-w64-mingw32-dlltool")).arg("-d").arg(&def).arg("-l").arg(&lib).output().unwrap();
    assert!(output.status.success(), "dlltool: {}", String::from_utf8_lossy(&output.stderr));
    lib
}

/// Run bald as GNU ld with the PE emulation for `arch`, in the test directory.
fn gnu_ld(t: &P, arch: &str, args: &[&str]) -> std::process::Output {
    Command::new(bald_test_support_base::bald_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(["--no-fork", "-m", if x64(arch) { "i386pep" } else { "i386pe" }])
        .args(args)
        .output()
        .unwrap()
}

fn gnu_link(t: &P, arch: &str, args: &[&str]) {
    let output = gnu_ld(t, arch, args);
    assert!(output.status.success(), "bald (GNU PE) failed: {}", String::from_utf8_lossy(&output.stderr));
}

/// Run bald as `ld.lld -m i386pep` (the LLD MinGW driver).
fn ld_lld(t: &P, args: &[&str]) {
    let link = t.path("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).unwrap();
    }
    let output = Command::new(&link)
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(["--no-fork", "-m", "i386pep"])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "bald (ld.lld) failed: {}", String::from_utf8_lossy(&output.stderr));
}

#[derive(Debug)]
struct Section {
    name: String,
    rva: u32,
    vsize: u32,
    raw: u32,
    raw_size: u32,
    chars: u32,
}

/// A minimal PE reader for the fields these tests compare.
struct Image {
    bytes: Vec<u8>,
    pe: usize,
    wide: bool,
    sections: Vec<Section>,
}

impl Image {
    fn read(path: &Path) -> Image {
        let bytes = std::fs::read(path).unwrap();
        let pe = u32_at(&bytes, 0x3c) as usize;
        let count = u16_at(&bytes, pe + 6) as usize;
        let optional = u16_at(&bytes, pe + 20) as usize;
        let wide = u16_at(&bytes, pe + 24) == 0x20b;
        let table = pe + 24 + optional;
        let sections = (0..count)
            .map(|index| {
                let at = table + 40 * index;
                let name = &bytes[at..at + 8];
                let end = name.iter().position(|&byte| byte == 0).unwrap_or(8);
                Section {
                    name: String::from_utf8_lossy(&name[..end]).into_owned(),
                    vsize: u32_at(&bytes, at + 8),
                    rva: u32_at(&bytes, at + 12),
                    raw_size: u32_at(&bytes, at + 16),
                    raw: u32_at(&bytes, at + 20),
                    chars: u32_at(&bytes, at + 36),
                }
            })
            .collect();
        Image { bytes, pe, wide, sections }
    }
    fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|section| section.name == name)
    }
    fn names(&self) -> Vec<&str> {
        self.sections.iter().map(|section| section.name.as_str()).collect()
    }
    fn optional(&self) -> usize {
        self.pe + 24
    }
    /// Data directory `index`: (RVA, size).
    fn directory(&self, index: usize) -> (u32, u32) {
        let at = self.optional() + if self.wide { 112 } else { 96 } + 8 * index;
        (u32_at(&self.bytes, at), u32_at(&self.bytes, at + 4))
    }
    fn offset(&self, rva: u32) -> usize {
        let section = self
            .sections
            .iter()
            .find(|section| (section.rva..section.rva + section.vsize.max(section.raw_size)).contains(&rva))
            .unwrap_or_else(|| panic!("RVA {rva:#x} is outside every section"));
        (rva - section.rva + section.raw) as usize
    }
    fn u32(&self, rva: u32) -> u32 {
        u32_at(&self.bytes, self.offset(rva))
    }
    fn word(&self, rva: u32) -> u64 {
        let at = self.offset(rva);
        if self.wide {
            u64::from_le_bytes(self.bytes[at..at + 8].try_into().unwrap())
        } else {
            u64::from(u32_at(&self.bytes, at))
        }
    }
    fn cstr(&self, rva: u32) -> String {
        let at = self.offset(rva);
        let end = self.bytes[at..].iter().position(|&byte| byte == 0).unwrap();
        String::from_utf8_lossy(&self.bytes[at..at + end]).into_owned()
    }
    /// The import descriptors: (descriptor RVA, DLL name RVA, DLL name,
    /// ILT RVA, IAT RVA, [(hint/name RVA, symbol)]).
    fn imports(&self) -> Vec<Import> {
        let (mut at, _) = self.directory(1);
        let width = if self.wide { 8 } else { 4 };
        let mut imports = Vec::new();
        loop {
            let (ilt, name, iat) = (self.u32(at), self.u32(at + 12), self.u32(at + 16));
            if ilt == 0 && name == 0 && iat == 0 {
                return imports;
            }
            let mut entries = Vec::new();
            let mut slot = ilt;
            loop {
                let value = self.word(slot);
                if value == 0 {
                    break;
                }
                let rva = u32::try_from(value).unwrap();
                entries.push((rva, self.cstr(rva + 2)));
                slot += width;
            }
            imports.push(Import { descriptor: at, name_rva: name, dll: self.cstr(name), ilt, iat, entries });
            at += 20;
        }
    }
}

#[derive(Debug)]
struct Import {
    descriptor: u32,
    name_rva: u32,
    dll: String,
    ilt: u32,
    iat: u32,
    entries: Vec<(u32, String)>,
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// `alpha.dll` (zeta, beta, mid) and `bravo.dll` (yy, xx) dlltool import
/// libraries, and an x86-64 object calling all five through `__imp_`.
fn two_dll_link(t: &P) -> PathBuf {
    dlltool(t, "x86_64", "alpha", &["zeta", "beta", "mid"]);
    dlltool(t, "x86_64", "bravo", &["yy", "xx"]);
    gas(
        t,
        "x86_64",
        "m",
        ".text\n.globl start\nstart:\n call *__imp_zeta(%rip)\n call *__imp_xx(%rip)\n call *__imp_beta(%rip)\n \
         call *__imp_yy(%rip)\n call *__imp_mid(%rip)\n ret\n",
    );
    t.path("m.o")
}

/// Severity: wrong-output (layout). GNU ld's default PE script
/// (`ld --verbose`, both emulations) builds the constructor tables at the
/// end of `.text`: `. = ALIGN(8); ___CTOR_LIST__ = .; __CTOR_LIST__ = .;
/// LONG(-1); LONG(-1); KEEP(*(.ctors)) ... LONG(0); LONG(0);` and the same
/// for `__DTOR_LIST__`, so the input `.ctors`/`.dtors` (data, writable) land
/// in `.text`, which then also carries IMAGE_SCN_CNT_INITIALIZED_DATA and
/// counts towards SizeOfInitializedData. Repro: `.text; start: ret` linked
/// `x86_64-w64-mingw32-ld -e start` -> GNU sections `.text .idata`, `.text`
/// VirtualSize 0x30 (code, then the two sentinel lists at 0x10/0x20); bald
/// moves the lists into a new 0x20-byte `.rdata`. With mingw-w64's CRT
/// (`gcc hello.c`) GNU's `.text` is 0x60000060 and SizeOfInitializedData
/// counts it; bald's is 0x60000020. Offending code: the GNU default-layout
/// `deferred_merges` of `.ctors`/`.dtors` into `.rdata` in
/// crates/bald-pe-write-link/src/lib.rs (`gnu_default_layout`).
#[test]
fn gnu_pe_constructor_lists_end_text() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(&t, "x86_64", "s", ".text\n.globl start\nstart: ret\n");
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "s.exe", "s.o"]);
    let image = Image::read(&t.path("s.exe"));
    assert!(image.section(".rdata").is_none(), "GNU keeps the lists in .text: {:?}", image.names());
    let text = image.section(".text").unwrap();
    assert_eq!(text.vsize, 0x30, "code, then __CTOR_LIST__ and __DTOR_LIST__ sentinels");
    assert_eq!(image.word(text.rva + 0x10), u64::MAX, "__CTOR_LIST__ head");
    assert_eq!(image.word(text.rva + 0x20), u64::MAX, "__DTOR_LIST__ head");
}

/// Severity: wrong-output (misaligned import lookup table). GNU ld's
/// i386pep default script places `. = ALIGN(8);` between the descriptor
/// terminator (`LONG (0)` x5) and `KEEP (SORT(*)(.idata$4))`, so the
/// 8-byte ILT entries of PE32+ start 8-aligned. Repro: dlltool import
/// libraries for alpha.dll and bravo.dll, `x86_64-w64-mingw32-ld m.o -L.
/// -lbravo -lalpha -e start` -> GNU: descriptors at 0x2000/0x2014, first
/// ILT at 0x2040; bald: ILT at descriptor table + 0x3c (4 mod 8), every
/// ILT/IAT entry misaligned. Offending code: the GNU traditional `.idata`
/// placement (crates/bald-pe-section-order/src/lib.rs `order` and
/// crates/bald-pe-section-placement) has no alignment step after `.idata$3`.
#[test]
fn gnu_pep_import_lookup_table_is_8_aligned() {
    if !mingw() {
        return;
    }
    let t = P::new();
    let object = two_dll_link(&t);
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "a.exe", object.to_str().unwrap(), "-L.", "-lbravo", "-lalpha"]);
    let image = Image::read(&t.path("a.exe"));
    let imports = image.imports();
    assert_eq!(imports.len(), 2);
    assert_eq!(imports[0].ilt - imports[0].descriptor, 0x40, "ILT after ALIGN(8): {imports:?}");
    assert_eq!(imports[0].ilt % 8, 0);
}

/// Severity: wrong-output (layout). GNU ld's default script sorts every
/// import piece by input file (`KEEP (SORT(*)(.idata$6))`,
/// `KEEP (SORT(*)(.idata$7))`: archive, then member name), the same order
/// as `.idata$4`/`$5`, so hint/name entries and DLL names follow the
/// lookup-table order; LLD's MinGW `fixGnuImportChunks` sorts all `.idata$*`
/// chunks the same way. Repro: `two_dll_link` with `-lbravo -lalpha` ->
/// GNU and ld.lld 23: hint/names beta, mid, zeta, xx, yy at increasing
/// RVAs and `alpha.dll`'s name before `bravo.dll`'s; bald (both drivers):
/// the ILT order is right but `.idata$6`/`$7` keep load order (yy, xx,
/// zeta, mid, beta; bravo.dll's name first). Offending code: `order` in
/// crates/bald-pe-section-order/src/lib.rs groups only `.idata$2`/`$4`/`$5`
/// (`grouped_import`).
#[test]
fn gnu_import_hint_names_and_dll_names_follow_member_order() {
    if !mingw() {
        return;
    }
    let t = P::new();
    let object = two_dll_link(&t);
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "g.exe", object.to_str().unwrap(), "-L.", "-lbravo", "-lalpha"]);
    ld_lld(&t, &["-e", "start", "-o", "l.exe", object.to_str().unwrap(), "-L.", "-lbravo", "-lalpha"]);
    for exe in ["g.exe", "l.exe"] {
        let imports = Image::read(&t.path(exe)).imports();
        let names: Vec<_> = imports.iter().flat_map(|import| import.entries.iter().map(|e| e.1.as_str())).collect();
        assert_eq!(names, ["beta", "mid", "zeta", "xx", "yy"], "{exe}: lookup-table order");
        let rvas: Vec<_> = imports.iter().flat_map(|import| import.entries.iter().map(|e| e.0)).collect();
        assert!(rvas.windows(2).all(|pair| pair[0] < pair[1]), "{exe}: hint/name RVAs {rvas:x?}");
        assert!(imports[0].name_rva < imports[1].name_rva, "{exe}: DLL names {imports:?}");
    }
}

/// Severity: wrong-output (section permissions). GNU ld's `.idata` output
/// section takes its flags from the import-library inputs, which are
/// writable data (dlltool's and GNU's own `.idata$N`, and the members GNU
/// synthesizes for short imports): `x86_64-w64-mingw32-ld` and
/// `i686-w64-mingw32-ld` both write Characteristics 0xC0000040 for
/// `.idata`. Repro: `two_dll_link` -> GNU `.idata` 0xC0000040; bald
/// 0x40000040. Offending code: the GNU fix-up table in
/// crates/bald-pe-write-link/src/lib.rs clears IMAGE_SCN_MEM_WRITE on
/// `.idata` (`b".idata" | b".rdata" | ... => (0x40000040, 0x80000000)`).
#[test]
fn gnu_pe_idata_is_writable() {
    if !mingw() {
        return;
    }
    let t = P::new();
    let object = two_dll_link(&t);
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "a.exe", object.to_str().unwrap(), "-L.", "-lbravo", "-lalpha"]);
    let image = Image::read(&t.path("a.exe"));
    let chars = image.section(".idata").unwrap().chars;
    assert_eq!(chars, 0xc000_0040, "GNU .idata Characteristics, got {chars:#x}");
}

/// Severity: wrong-output (data directory). GNU ld's `.idata` output
/// statement always holds the descriptor terminator (`LONG (0)` x5, then
/// `ALIGN(8)` on i386pep), and bfd's `_bfd_XXi_swap_aouthdr_out` sets the
/// Import Directory to the whole `.idata` section (no `.idata$2` symbol
/// narrows it). Repro: `two_dll_link` -> GNU Import Directory
/// (0x2000, 0x100) = the whole 0x100-byte `.idata`; bald (RVA, 0x3c).
/// With no imports at all (`start: ret`), GNU still emits `.idata` (0x18
/// zero bytes on x86-64, 0x14 on i386) and points the directory at it;
/// bald emits no `.idata` and a zero directory. Offending code:
/// `import_directories` in crates/bald-pe-image-metadata/src/metadata.rs
/// (descriptor-table size in every mode) and the empty-table elision in
/// crates/bald-pe-import/src/lib.rs (`plan_inner`).
#[test]
fn gnu_pe_import_directory_spans_idata() {
    if !mingw() {
        return;
    }
    let t = P::new();
    let object = two_dll_link(&t);
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "a.exe", object.to_str().unwrap(), "-L.", "-lbravo", "-lalpha"]);
    let image = Image::read(&t.path("a.exe"));
    let idata = image.section(".idata").unwrap();
    assert_eq!(image.directory(1), (idata.rva, idata.vsize), "Import Directory is the whole .idata");

    gas(&t, "x86_64", "s", ".text\n.globl start\nstart: ret\n");
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "s.exe", "s.o"]);
    let image = Image::read(&t.path("s.exe"));
    let idata = image.section(".idata").expect("GNU always emits the terminator in .idata");
    assert_eq!((idata.vsize, image.directory(1)), (0x18, (idata.rva, 0x18)));
}
