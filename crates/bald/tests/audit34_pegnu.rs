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
    /// The import descriptors, with each lookup-table entry's hint/name RVA
    /// and symbol.
    fn imports(&self) -> Vec<Import> {
        let (mut at, _) = self.directory(1);
        let width = if self.wide { 8 } else { 4 };
        let mut imports = Vec::new();
        loop {
            let (ilt, name) = (self.u32(at), self.u32(at + 12));
            if ilt == 0 && name == 0 {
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
            imports.push(Import { descriptor: at, name_rva: name, dll: self.cstr(name), ilt, entries });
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
fn gnu_pe_constructor_lists_follow_binutils_2_44_rdata() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(&t, "x86_64", "s", ".text\n.globl start\nstart: ret\n");
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "s.exe", "s.o"]);
    let image = Image::read(&t.path("s.exe"));
    // GNU 2.44 moved the lists from the older .text layout to .rdata.
    // Independently checked against x86_64-w64-mingw32-ld 2.44.
    let data = image.section(".rdata").unwrap();
    assert_eq!(data.vsize, 0x20, "__CTOR_LIST__ and __DTOR_LIST__ sentinels");
    assert_eq!(image.word(data.rva), u64::MAX, "__CTOR_LIST__ head");
    assert_eq!(image.word(data.rva + 0x10), u64::MAX, "__DTOR_LIST__ head");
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

/// Severity: wrong-output (section permissions, hardening). GNU ld 2.44
/// writes `.idata` read-only, Characteristics 0x40000040, whatever the
/// flags of the import-library inputs. Binutils commit db00f6c3 ("PE LD:
/// Merge .CRT .ctors and .dtors into .rdata", PR 32264) made the change to
/// match Microsoft's linker and keep the `__imp_` pointers from being
/// overwritten after load; the Windows loader unprotects the import
/// address table while it binds. Binutils 2.42 (2.41.90.20240122) wrote
/// 0xC0000040, which this test originally pinned. bald must keep
/// delay-import address slots writable when `.idata` is read-only: see
/// `audit47_gnupedelay`. Repro: `two_dll_link` -> GNU ld 2.44 `.idata`
/// 0x40000040; bald 0xC0000040.
#[test]
fn gnu_pe_idata_is_read_only() {
    if !mingw() {
        return;
    }
    let t = P::new();
    let object = two_dll_link(&t);
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "a.exe", object.to_str().unwrap(), "-L.", "-lbravo", "-lalpha"]);
    let image = Image::read(&t.path("a.exe"));
    let chars = image.section(".idata").unwrap().chars;
    assert_eq!(chars, 0x4000_0040, "GNU ld 2.44 .idata Characteristics, got {chars:#x}");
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

impl Image {
    /// The export name table, in table order.
    fn export_names(&self) -> Vec<String> {
        let (at, _) = self.directory(0);
        if at == 0 {
            return Vec::new();
        }
        let (count, names) = (self.u32(at + 24), self.u32(at + 32));
        (0..count).map(|index| self.cstr(self.u32(names + 4 * index))).collect()
    }
}

/// The external symbols an archive's members define, per `nm`.
fn archive_symbols(arch: &str, archive: &Path) -> Vec<String> {
    let output = Command::new(format!("{arch}-w64-mingw32-nm")).arg(archive).output().unwrap();
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() == 3 && fields[1].chars().all(|c| c.is_ascii_uppercase())).then(|| fields[2].to_string())
        })
        .collect()
}

/// Severity: wrong-output (import order). GNU ld turns each short-import
/// member (llvm-dlltool, lib.exe) into a full import object and places it
/// with `SORT(*)(.idata$N)`: by archive name, then member name, and every
/// short member of one archive has the same name (the DLL's), so the
/// lookup table keeps archive (load) order. Only LLD sorts a DLL's imports
/// by symbol name. Repro: `llvm-dlltool -m i386:x86-64` for alpha.dll
/// exporting zeta, beta, mid (archive order), object calling mid, beta,
/// zeta through `__imp_`, `x86_64-w64-mingw32-ld -lalpha` -> GNU ILT/IAT
/// order zeta, beta, mid; ld.lld 23: beta, mid, zeta; bald GNU: beta, mid,
/// zeta. Offending code: `group` in crates/bald-pe-import/src/lib.rs sorts
/// every DLL's imports by symbol whatever the personality.
#[test]
fn gnu_short_imports_keep_archive_order() {
    if !mingw() {
        return;
    }
    let t = P::new();
    let Some(lib) = t.import_lib("alpha", &["zeta", "beta", "mid"]) else {
        return;
    };
    gas(
        &t,
        "x86_64",
        "m",
        ".text\n.globl start\nstart:\n call *__imp_mid(%rip)\n call *__imp_beta(%rip)\n call *__imp_zeta(%rip)\n ret\n",
    );
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "a.exe", "m.o", lib.to_str().unwrap()]);
    let imports = Image::read(&t.path("a.exe")).imports();
    let names: Vec<_> = imports[0].entries.iter().map(|entry| entry.1.as_str()).collect();
    assert_eq!(names, ["zeta", "beta", "mid"]);
}

/// Severity: wrong-output (layout). LLD's MinGW mode always creates the
/// `__CTOR_LIST__`/`__DTOR_LIST__` sentinel tables in `.rdata`
/// (`Writer::insertCtorDtorSymbols`, ld.lld 18 and 23 alike), referenced or
/// not. Repro: `.text; start: ret`, `ld.lld -m i386pep -e start` -> LLD 23:
/// `.rdata` 0x20 bytes, `-1, 0, -1, 0`; bald: a 1-byte `.rdata` and no
/// lists (only a referenced list is synthesized). Offending code:
/// `ctor_needed`/`dtor_needed` in crates/bald-pe-write-symbols/src/symbols.rs.
#[test]
fn ld_lld_mingw_always_emits_constructor_lists() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(&t, "x86_64", "s", ".text\n.globl start\nstart: ret\n");
    ld_lld(&t, &["-e", "start", "-o", "s.exe", "s.o"]);
    let image = Image::read(&t.path("s.exe"));
    let rdata = image.section(".rdata").unwrap();
    assert_eq!(rdata.vsize, 0x20, "the two sentinel lists");
    assert_eq!((image.word(rdata.rva), image.word(rdata.rva + 0x10)), (u64::MAX, u64::MAX));
}

/// Severity: wrong-output (layout). LLD's `PseudoRelocTableChunk` is
/// empty when no runtime pseudo-relocation is needed, so
/// `__RUNTIME_PSEUDO_RELOC_LIST__`, its `_END__` and the following
/// `__CTOR_LIST__` share one address. Repro: `.data` holding
/// `.quad __RUNTIME_PSEUDO_RELOC_LIST__, __RUNTIME_PSEUDO_RELOC_LIST_END__,
/// __CTOR_LIST__`, `ld.lld -m i386pep` -> LLD 23: all three 0x140002000;
/// bald: the list is a reserved 1-byte chunk, so `__CTOR_LIST__` is 8
/// bytes later. Offending code: `reserve` in
/// crates/bald-pe-image-relocations/src/pseudo_reloc.rs reserves
/// `u64::from(!opts.gnu_ld)` bytes for non-GNU MinGW links.
#[test]
fn ld_lld_mingw_empty_pseudo_reloc_list_takes_no_space() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(
        &t,
        "x86_64",
        "r",
        ".text\n.globl start\nstart: ret\n.data\n.quad __RUNTIME_PSEUDO_RELOC_LIST__\n\
         .quad __RUNTIME_PSEUDO_RELOC_LIST_END__\n.quad __CTOR_LIST__\n",
    );
    ld_lld(&t, &["-e", "start", "-o", "r.exe", "r.o"]);
    let image = Image::read(&t.path("r.exe"));
    let data = image.section(".data").unwrap().rva;
    let values = [image.word(data), image.word(data + 8), image.word(data + 16)];
    assert_eq!(values, [values[0]; 3], "list start, list end, __CTOR_LIST__: {values:x?}");
}

/// Severity: wrong-output (link failure with GNU ld). GNU ld's
/// `--out-implib` (`pe-dll.c` `make_one`) gives every DATA export an
/// `__nm_<name>` symbol on its `.idata$6`, which GNU's v1 auto-import
/// (`--enable-runtime-pseudo-reloc-v1`, `make_import_fixup_entry`) looks
/// up. Repro: i686 `d.dll` exporting `int var` (auto-exported data),
/// `--out-implib libd.a` -> GNU members define `__imp__var` and
/// `__nm__var`; bald's define only `__imp__var`, and `i686-w64-mingw32-gcc
/// main.o -L. -ld -Wl,--enable-runtime-pseudo-reloc-v1` then fails with
/// "undefined reference to `var'" against bald's library (links and runs
/// against GNU's). Offending code: the GNU-style member writer in
/// crates/bald-pe-implib/src/compat.rs.
#[test]
fn gnu_out_implib_names_data_exports_for_auto_import() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(
        &t,
        "i686",
        "d",
        ".text\n.globl _f\n.def _f; .scl 2; .type 32; .endef\n_f: ret\n.data\n.globl _var\n_var: .long 42\n",
    );
    gnu_link(&t, "i686", &["-shared", "-e", "_f", "-o", "d.dll", "d.o", "--out-implib", "libd.a"]);
    let symbols = archive_symbols("i686", &t.path("libd.a"));
    assert!(symbols.iter().any(|symbol| symbol == "__imp__var"), "{symbols:?}");
    assert!(symbols.iter().any(|symbol| symbol == "__nm__var"), "GNU's auto-import name symbol: {symbols:?}");
}

/// Severity: wrong-output (missing import, runtime failure). GNU ld names
/// an `--out-implib` library's descriptor and DLL-name symbols after the
/// whole DLL file name (`pe-dll.c`: `dll_symname`, every non-alphanumeric
/// byte `_`): `_head_x_dll`/`x_dll_iname` for x.dll, `_head_x_ocx` for
/// x.ocx, with the target's underscore on i386 (`__head_d_dll`,
/// `_d_dll_iname`). Bald uses the stem only (`_head_x_iname`, `x_iname`,
/// no i386 underscore), so libraries for two DLLs with one stem define the
/// same symbols and the second DLL's imports silently vanish. Repro:
/// `-shared a.o -o x.dll --out-implib libxa.a`, `-shared b.o -o x.ocx
/// --out-implib libxb.a`, then an exe calling `*__imp_fa` and `*__imp_fb`
/// with `-lxa -lxb`: with GNU's libraries both GNU ld and bald import fa
/// from x.dll and fb from x.ocx; with bald's, both linkers write one
/// descriptor (x.dll, fa only) and fb is not imported at all. Offending
/// code: `members`/`descriptor_name` in crates/bald-pe-implib/src/descriptor.rs.
#[test]
fn gnu_out_implib_symbols_name_the_whole_dll() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(&t, "x86_64", "a", ".text\n.globl fa\nfa: ret\n");
    gas(&t, "x86_64", "b", ".text\n.globl fb\nfb: ret\n");
    gas(&t, "x86_64", "m", ".text\n.globl start\nstart: call *__imp_fa(%rip)\n call *__imp_fb(%rip)\n ret\n");
    gnu_link(&t, "x86_64", &["-shared", "-o", "x.dll", "a.o", "--out-implib", "libxa.a"]);
    gnu_link(&t, "x86_64", &["-shared", "-o", "x.ocx", "b.o", "--out-implib", "libxb.a"]);
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "m.exe", "m.o", "-L.", "-lxa", "-lxb"]);
    let imports = Image::read(&t.path("m.exe")).imports();
    let found: Vec<_> = imports
        .iter()
        .map(|import| (import.dll.as_str(), import.entries.iter().map(|e| e.1.as_str()).collect::<Vec<_>>()))
        .collect();
    assert_eq!(found, [("x.dll", vec!["fa"]), ("x.ocx", vec!["fb"])]);
    let symbols = archive_symbols("x86_64", &t.path("libxa.a"));
    assert!(symbols.iter().any(|symbol| symbol == "_head_x_dll"), "{symbols:?}");
}

/// Severity: wrong-output (export table). GNU ld's automatic export filter
/// (`pe-dll.c` `auto_export`) is not LLD's: it compares names after
/// dropping i386's leading underscore, its i386 entry-point list is
/// `DllMain@12`, `DllEntryPoint@0`, `DllMainCRTStartup@12`, ..., and it
/// also drops `cygwin_crt0`, `cygwin_premain0..3` (and on i386
/// `cygwin_attach_dll`), the `_IMPORT_DESCRIPTOR_` prefix and
/// `_NULL_IMPORT_DESCRIPTOR`. Repro (one `ret`, all names global):
/// i686 `_DllMain@12 _DllEntryPoint@12 __nm_x _.weak.foo _cygwin_crt0
/// _cygwin_attach_dll _cygwin_premain0 _keep`, `-shared -e _DllMain@12` ->
/// GNU exports `DllEntryPoint@12 _nm_x keep`; bald `.weak.foo
/// cygwin_attach_dll cygwin_crt0 cygwin_premain0 keep`. x86-64 `DllMain
/// DllEntryPoint _IMPORT_DESCRIPTOR_x _NULL_IMPORT_DESCRIPTOR cygwin_crt0
/// cygwin_attach_dll cygwin_premain0 keep` -> GNU `cygwin_attach_dll keep`;
/// bald also `_IMPORT_DESCRIPTOR_x _NULL_IMPORT_DESCRIPTOR cygwin_crt0
/// cygwin_premain0`. Offending code: crates/bald-pe-auto-export (LLD's
/// `AutoExporter` lists in exclusions.tsv / `default_allows_for`, used for
/// GNU links too).
#[test]
fn gnu_auto_export_uses_gnu_exclusions() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(
        &t,
        "i686",
        "x32",
        ".text\n.globl _DllMain@12, _DllEntryPoint@12, __nm_x, _.weak.foo, _cygwin_crt0, _cygwin_attach_dll, \
         _cygwin_premain0, _keep\n_DllMain@12: _DllEntryPoint@12: __nm_x: _.weak.foo: _cygwin_crt0: \
         _cygwin_attach_dll: _cygwin_premain0: _keep: ret\n",
    );
    gnu_link(&t, "i686", &["-shared", "-e", "_DllMain@12", "-o", "x32.dll", "x32.o"]);
    assert_eq!(Image::read(&t.path("x32.dll")).export_names(), ["DllEntryPoint@12", "_nm_x", "keep"]);
    gas(
        &t,
        "x86_64",
        "x64",
        ".text\n.globl DllMain, DllEntryPoint, _IMPORT_DESCRIPTOR_x, _NULL_IMPORT_DESCRIPTOR, cygwin_crt0, \
         cygwin_attach_dll, cygwin_premain0, keep\nDllMain: DllEntryPoint: _IMPORT_DESCRIPTOR_x: \
         _NULL_IMPORT_DESCRIPTOR: cygwin_crt0: cygwin_attach_dll: cygwin_premain0: keep: ret\n",
    );
    gnu_link(&t, "x86_64", &["-shared", "-e", "DllMain", "-o", "x64.dll", "x64.o"]);
    assert_eq!(Image::read(&t.path("x64.dll")).export_names(), ["cygwin_attach_dll", "keep"]);
}

/// Severity: wrong-output (layout of the CRT tables). GNU ld's default
/// script fills `.CRT` with `SORT(.CRT$XC*)`, `SORT(.CRT$XI*)`,
/// `SORT(.CRT$XL*)`, `SORT(.CRT$XP*)`, `SORT(.CRT$XT*)` in that order; any
/// other `.CRT$` input (mingw-w64's `tlssup.o` has `.CRT$XDA`/`$XDZ`) goes
/// after them, sorted by name. Repro: sections .CRT$XTA XDZ XPA XLA XIA XCA
/// XDA XAB XZZ holding 1..9 -> GNU `.CRT` 6 5 4 3 1 8 7 2 9; bald sorts all
/// of them by name: 8 6 7 2 5 4 3 1 9 (and with the CRT, `__xd_a` lands
/// between XC and XI, moving the TLS callback array). Offending code: the
/// GNU `.CRT` grouping in crates/bald-pe-section-discovery /
/// crates/bald-pe-section-order (plain `$` name sort).
#[test]
fn gnu_pe_crt_groups_follow_the_default_script() {
    if !mingw() {
        return;
    }
    let t = P::new();
    let mut source = String::from(".text\n.globl start\nstart: ret\n");
    for (value, suffix) in ["XTA", "XDZ", "XPA", "XLA", "XIA", "XCA", "XDA", "XAB", "XZZ"].iter().enumerate() {
        source.push_str(&format!(".section .CRT${suffix},\"dw\"\n.quad {}\n", value + 1));
    }
    gas(&t, "x86_64", "c", &source);
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "c.exe", "c.o"]);
    let image = Image::read(&t.path("c.exe"));
    assert!(image.section(".CRT").is_none(), "GNU 2.44 merges CRT groups into .rdata");
    let values = markers(&image, ".rdata", 9);
    assert_eq!(values, [6, 5, 4, 3, 1, 8, 7, 2, 9]);
}

/// Severity: wrong-output (TLS directory bytes). GNU ld leaves the TLS
/// directory `_tls_used` as its object defines it (mingw-w64's tlssup.c:
/// Characteristics 0); only LLD (`Writer::fixTlsAlignment`) writes the
/// `.tls` alignment into Characteristics. Repro: `.tls` aligned 16 and an
/// all-zero 40-byte `_tls_used` in `.rdata` -> GNU Characteristics 0x0;
/// bald 0x500000 (IMAGE_SCN_ALIGN_16BYTES); with the real CRT (`gcc
/// tls.c`) GNU 0 and bald 0x400000 (x86-64) / 0x300000 (i686). Offending
/// code: `tls` in crates/bald-pe-image-metadata/src/metadata.rs calls
/// `set_tls_alignment` for every personality (from
/// crates/bald-pe-write-link/src/lib.rs).
#[test]
fn gnu_pe_tls_directory_characteristics_are_left_alone() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(
        &t,
        "x86_64",
        "tls",
        ".text\n.globl start\nstart: ret\n.section .tls,\"dw\"\n.p2align 4\n.quad 1\n.section .rdata,\"dr\"\n\
         .globl _tls_used\n_tls_used: .quad 0,0,0,0\n.long 0,0\n",
    );
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "t.exe", "tls.o"]);
    let image = Image::read(&t.path("t.exe"));
    let (directory, size) = image.directory(9);
    assert_eq!(size, 0x28);
    assert_eq!(image.u32(directory + 36), 0, "TLS Characteristics");
}

/// Severity: wrong-output (dead code). GNU ld's i386pe emulation
/// (`ld/emultempl/pe.em`) excludes an import-library member's jump stub
/// (`.text`) when nothing references the stub symbol, only its `__imp_`
/// slot; i386pep keeps them. GCC calls Win32 APIs through `__imp__`, so a
/// MinGW i686 program carries one stub per kernel32 import with bald.
/// Repro: i686 dlltool library for z.dll exporting `zz@4`, object `call
/// *__imp__zz@4` -> GNU: the member's `.text` is listed under "Discarded
/// input sections" and the image's `.text` holds no `jmp *[__imp__zz@4]`
/// (`ff 25`); bald keeps the 8-byte `_zz@4` stub. Offending code: GNU-mode
/// import member placement keeps every member section
/// (crates/bald-pe-section-discovery / bald-pe-section-gc have no i386pe
/// stub rule).
#[test]
fn gnu_i386pe_drops_unreferenced_import_stubs() {
    if !mingw() {
        return;
    }
    let t = P::new();
    dlltool(&t, "i686", "z", &["zz@4"]);
    gas(&t, "i686", "a", ".text\n.globl _start\n_start: call *__imp__zz@4\n ret\n");
    gnu_link(&t, "i686", &["-e", "_start", "-o", "a.exe", "a.o", "-L.", "-lz"]);
    let image = Image::read(&t.path("a.exe"));
    let text = image.section(".text").unwrap();
    let code = &image.bytes[text.raw as usize..(text.raw + text.vsize) as usize];
    assert!(!code.windows(2).any(|pair| pair == [0xff, 0x25]), "no `_zz@4` jump stub in .text: {code:02x?}");
}

/// Severity: wrong-output (invalid command accepted). GNU ld's two PE
/// emulations take different options: `--high-entropy-va` (and its
/// `--disable-` form) exist only in i386pep (`pep.em`), and
/// `--large-address-aware` / `--disable-large-address-aware` only in
/// i386pe (`pe.em`); each rejects the other's ("unrecognized option").
/// Repro: `i686-w64-mingw32-ld --high-entropy-va a.o` and
/// `x86_64-w64-mingw32-ld --large-address-aware a.o` -> GNU errors; bald
/// links (silently ignoring `--high-entropy-va` on i386). Offending code:
/// crates/bald-args-pe-gnu (one union of `pe.em` and `pep.em` long options
/// for both emulations; `header_switch`).
#[test]
fn gnu_pe_emulations_reject_each_others_options() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(&t, "i686", "a32", ".text\n.globl _start\n_start: ret\n");
    gas(&t, "x86_64", "a64", ".text\n.globl start\nstart: ret\n");
    let output = gnu_ld(&t, "i686", &["-e", "_start", "--high-entropy-va", "-o", "a32.exe", "a32.o"]);
    assert!(!output.status.success(), "i386pe has no --high-entropy-va");
    let output = gnu_ld(&t, "x86_64", &["-e", "start", "--large-address-aware", "-o", "a64.exe", "a64.o"]);
    assert!(!output.status.success(), "i386pep has no --large-address-aware");
}

/// Severity: wrong-output (`--output-def` text). GNU ld's
/// `pe_dll_generate_def_file` indents each export with four spaces,
/// writes a forwarder like an internal name (`name = target`), and orders
/// the flags `PRIVATE`, `CONSTANT`, `NONAME`, `DATA`. Repro: `e.def` with
/// `f1 @5 NONAME PRIVATE`, `f2 @3`, `fwd = kernel32.Sleep`,
/// `x86_64-w64-mingw32-ld -shared e.o e.def -e f1 --output-def e.out` ->
/// GNU `    f1 @5 PRIVATE NONAME` / `    f2 @3` / `    fwd =
/// kernel32.Sleep @4`; bald `  f1 @5 NONAME PRIVATE` / `  f2 @3` /
/// `  fwd=kernel32.Sleep @4`. (ld.lld's `--output-def` matches LLD.)
/// Offending code: `definition_file` in crates/bald-pe-implib/src/lib.rs.
#[test]
fn gnu_output_def_matches_gnu_text() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(
        &t,
        "x86_64",
        "e",
        ".text\n.globl f1,f2\n.def f1; .scl 2; .type 32; .endef\nf1: ret\n.def f2; .scl 2; .type 32; .endef\nf2: ret\n",
    );
    std::fs::write(t.path("e.def"), "LIBRARY e.dll\nEXPORTS\nf1 @5 NONAME PRIVATE\nf2 @3\nfwd = kernel32.Sleep\n")
        .unwrap();
    gnu_link(&t, "x86_64", &["-shared", "e.o", "e.def", "-e", "f1", "-o", "e.dll", "--output-def", "e.out"]);
    assert_eq!(
        std::fs::read_to_string(t.path("e.out")).unwrap(),
        "LIBRARY \"e.dll\" BASE=0x180000000\nEXPORTS\n    f1 @5 PRIVATE NONAME\n    f2 @3\n    \
         fwd = kernel32.Sleep @4\n"
    );
}

/// Severity: wrong-output (export table); same root cause as
/// `gnu_auto_export_uses_gnu_exclusions` (A34-PEGNU-11): GNU ld's
/// `autofilter_liblist`/`autofilter_objlist` are not LLD's. GNU never
/// auto-exports from libgcc, libgcc_s, libstdc++ (also `libstdc++.dll.a`),
/// libmingw32, libmingwex, libg2c, libsupc++, libobjc, libgcj, libmsvcrt,
/// libmsvcrt-os, libucrt, libucrtbase, libcygwin, or crt0/1/2, dllcrt1/2,
/// gcrt0/1/2, crtbegin, crtend; it does export from libpthread,
/// libwinpthread, libunwind, libc++, libc++abi, libucrtapp, libmsys-2.0,
/// libclang_rt.*, crt1u.o and crt2u.o, which only LLD filters. Repro: one
/// global per whole-archive library / object, `x86_64-w64-mingw32-ld
/// -shared` -> GNU exports `libwinpthread.a`'s, `libc++.a`'s and
/// `crt2u.o`'s symbols and not `libstdc++.dll.a`'s; bald the opposite.
/// Offending code: EXCLUDED_LIBRARIES / EXCLUDED_OBJECTS in
/// crates/bald-pe-auto-export (exclusions.tsv), applied to GNU links.
#[test]
fn gnu_auto_export_library_filter_is_gnus() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(&t, "x86_64", "k", ".text\n.globl keep\nkeep: ret\n");
    let mut args = vec!["-shared".to_string(), "-e".into(), "keep".into(), "-o".into(), "x.dll".into(), "k.o".into()];
    args.push("--whole-archive".into());
    for (index, library) in ["libwinpthread", "libc++", "libstdc++.dll"].iter().enumerate() {
        gas(&t, "x86_64", &format!("l{index}"), &format!(".text\n.globl lib{index}\nlib{index}: ret\n"));
        let archive = format!("{library}.a");
        let output =
            Command::new("ar").arg("rc").arg(t.path(&archive)).arg(t.path(&format!("l{index}.o"))).output().unwrap();
        assert!(output.status.success());
        args.push(archive);
    }
    args.push("--no-whole-archive".into());
    gas(&t, "x86_64", "crt2u", ".text\n.globl startup\nstartup: ret\n");
    args.push("crt2u.o".into());
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    gnu_link(&t, "x86_64", &args);
    assert_eq!(Image::read(&t.path("x.dll")).export_names(), ["keep", "lib0", "lib1", "startup"]);
}

/// Severity: wrong-output (TLS template order); same root cause as
/// `gnu_pe_crt_groups_follow_the_default_script` (A34-PEGNU-12): bald
/// sorts `$` groups by name instead of following the default script, which
/// for `.tls` is `KEEP (*(.tls$AAA)) KEEP (*(.tls)) KEEP (*(.tls$))
/// KEEP (*(SORT(.tls$*))) KEEP (*(.tls$ZZZ))`. Repro: `.tls$ZZZ`, `.tls$B`,
/// `.tls`, `.tls$AAA`, `.tls$A`, `.tls$`, `.tls$AA` holding 1..7 -> GNU
/// `.tls` 4 3 6 5 7 2 1 (`.tls$AAA` first, so a `_tls_start` there opens
/// the template); bald 3 6 5 7 4 2 1.
#[test]
fn gnu_pe_tls_aaa_opens_the_template() {
    if !mingw() {
        return;
    }
    let t = P::new();
    let mut source = String::from(".text\n.globl start\nstart: ret\n");
    for (value, suffix) in ["$ZZZ", "$B", "", "$AAA", "$A", "$", "$AA"].iter().enumerate() {
        source.push_str(&format!(".section .tls{suffix},\"dw\"\n.quad {}\n", value + 1));
    }
    gas(&t, "x86_64", "tls", &source);
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "t.exe", "tls.o"]);
    let image = Image::read(&t.path("t.exe"));
    let tls = image.section(".tls").unwrap().rva;
    let values: Vec<_> = (0..7).map(|index| image.word(tls + 8 * index)).collect();
    assert_eq!(values, [4, 3, 6, 5, 7, 2, 1]);
}

/// The small marker values (1..=`max`) stored as aligned words in
/// `section`, in address order.
fn markers(image: &Image, section: &str, max: u64) -> Vec<u64> {
    let Some(section) = image.section(section) else {
        return Vec::new();
    };
    (0..section.vsize / 8).map(|index| image.word(section.rva + 8 * index)).filter(|v| (1..=max).contains(v)).collect()
}

/// Severity: wrong-output (valid input rejected). GNU as gives a
/// `.gnu.linkonce.*` section the COMDAT flag (selection ANY) even when no
/// external symbol is defined in it; GNU ld treats it as link-once by name
/// and links it, and LLD 23 (`ld.lld -m i386pep`) accepts it as well. Bald
/// requires a COMDAT leader. Repro: `.section .gnu.linkonce.r.x,"dr";
/// .quad 5` referenced from `.data` (`.quad .gnu.linkonce.r.x`),
/// `x86_64-w64-mingw32-ld -e start` -> GNU links (the pointer reaches the
/// 5); bald: "COMDAT section 4 has no external leader symbol". Offending
/// code: crates/bald-pe-comdat/src/lib.rs (the leader `bail!`).
#[test]
fn gnu_linkonce_section_without_symbol_links() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(
        &t,
        "x86_64",
        "lo",
        ".text\n.globl start\nstart: ret\n.section .gnu.linkonce.r.x,\"dr\"\n.quad 5\n.data\n.quad .gnu.linkonce.r.x\n",
    );
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "lo.exe", "lo.o"]);
    let image = Image::read(&t.path("lo.exe"));
    let base = if image.wide { u64_at(&image.bytes, image.optional() + 24) } else { 0 };
    let pointer = image.word(image.section(".data").unwrap().rva);
    assert_eq!(image.word(u32::try_from(pointer - base).unwrap()), 5);
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Severity: wrong-output (layout). GNU ld's default script sorts only the
/// `$` groups: `*(.text) *(SORT(.text$*)) *(.text.*)` keeps `.text.*`
/// inputs (GCC's `.text.startup`, `.text.unlikely`, `-ffunction-sections`
/// ELF-style names) in input order, and `.data` is `*(.data) *(.data2)
/// *(SORT(.data$*)) KEEP(*(.jcr))`, so `.data2` precedes every `.data$`.
/// Repro: `.text.foo` (1) then `.text.a` (2), `.data$a` (3) then `.data2`
/// (4) -> GNU `.text` 1 2, `.data` 4 3; bald `.text` 2 1, `.data` 3 4 (each
/// sorted by name key). Offending code: `gnu_placement` in
/// crates/bald-pe-section-discovery/src/lib.rs (`(b".text", key())` and
/// `(b".data", key())` name keys).
#[test]
fn gnu_pe_elf_style_text_and_data2_keep_script_order() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(
        &t,
        "x86_64",
        "o",
        ".text\n.globl start\nstart: ret\n.section .text.foo,\"xr\"\n.p2align 3\n.quad 1\n.section .text.a,\"xr\"\n\
         .p2align 3\n.quad 2\n.section .data$a,\"dw\"\n.quad 3\n.section .data2,\"dw\"\n.quad 4\n",
    );
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "o.exe", "o.o"]);
    let image = Image::read(&t.path("o.exe"));
    assert_eq!((markers(&image, ".text", 4), markers(&image, ".data", 4)), (vec![1, 2], vec![4, 3]));
}

/// Severity: wrong-output (layout, extra output sections). GNU ld's default
/// script collects `KEEP (*(SORT_NONE(.init)))` first in `.text`, then
/// `.text` ..., `*(.glue_7t) *(.glue_7)`, the constructor lists and
/// `KEEP (*(SORT_NONE(.fini)))`; `.data` ends with
/// `*(.data_cygwin_nocopy)`. Repro: `.init` (1), `.fini` (2), `.glue_7`
/// (3), `.data_cygwin_nocopy` (4) -> GNU sections `.text .data .idata`,
/// `.text` 1, code, 3, lists, 2 and `.data` 4; bald adds output sections
/// `.init`, `.fini`, `.glue_7`, `.data_cy`. Offending code: `gnu_placement`
/// in crates/bald-pe-section-discovery/src/lib.rs (no rule for these
/// names).
#[test]
fn gnu_pe_init_fini_glue_and_nocopy_join_text_and_data() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(
        &t,
        "x86_64",
        "o",
        ".text\n.globl start\nstart: ret\n.section .init,\"xr\"\n.p2align 3\n.quad 1\n.section .fini,\"xr\"\n\
         .p2align 3\n.quad 2\n.section .glue_7,\"xr\"\n.p2align 3\n.quad 3\n.section .data_cygwin_nocopy,\"dw\"\n\
         .quad 4\n",
    );
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "o.exe", "o.o"]);
    let image = Image::read(&t.path("o.exe"));
    let names: Vec<_> = image.names().into_iter().filter(|name| *name != ".idata" && *name != ".rdata").collect();
    assert_eq!(names, [".text", ".data"]);
    assert_eq!((markers(&image, ".text", 4), markers(&image, ".data", 4)), (vec![1, 3, 2], vec![4]));
}

/// Severity: wrong-output (layout). GNU ld's default script has no SORT for
/// unwind data: `.xdata BLOCK(...) : { KEEP(*(.xdata*)) }` keeps GCC's
/// per-COMDAT `.xdata$<function>` sections in input order (so with GCC's
/// C++ runtime the `.pdata` unwind-info RVAs are not monotonic in GNU's
/// image). Repro: `.xdata$b` (1), `.xdata` (2), `.xdata$a` (3) -> GNU
/// `.xdata` 1 2 3; bald 2 3 1 (`$` name sort). `g++ -static e.cpp`: GNU's
/// 810 `.pdata` entries reference `.xdata` out of order, bald's in order.
/// Offending code: the GNU-mode `$` grouping (crates/bald-pe-section-
/// discovery `discover` / crates/bald-pe-section-order `order`), which
/// sorts `.xdata$*` like `.text$*`.
#[test]
fn gnu_pe_xdata_keeps_input_order() {
    if !mingw() {
        return;
    }
    let t = P::new();
    gas(
        &t,
        "x86_64",
        "x",
        ".text\n.globl start\nstart: ret\n.section .xdata$b,\"dr\"\n.quad 1\n.section .xdata,\"dr\"\n.quad 2\n\
         .section .xdata$a,\"dr\"\n.quad 3\n",
    );
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "x.exe", "x.o"]);
    assert_eq!(markers(&Image::read(&t.path("x.exe")), ".xdata", 3), [1, 2, 3]);
}

/// Severity: wrong-output (layout). When it auto-imports anything, GNU ld
/// (`pe-dll.c` `pe_create_runtime_relocator_reference`) adds an input
/// object `<out>_ertr000001.o` whose `.rdata` holds an RVA of
/// `_pei386_runtime_relocator` (PE_IDATA5_SIZE bytes: 8 on x86-64, 4 on
/// i386), placed by `*(.rdata)` ahead of the pseudo-relocation list; it is
/// what pulls the relocator out of libmingw32.a. Repro: dlltool library
/// for v.dll exporting `var DATA`, object defining `start` and
/// `_pei386_runtime_relocator` (at `.text`+1) with `.data: .quad var`,
/// `x86_64-w64-mingw32-ld -e start -lv` -> GNU `.rdata` 0x20 bytes: 0x1001
/// (the relocator's RVA), 0, then the 0x18-byte v2 list; bald starts
/// `.rdata` with the list. Offending code: `reserve` in
/// crates/bald-pe-image-relocations/src/pseudo_reloc.rs reserves only the
/// list (no relocator reference).
#[test]
fn gnu_pe_auto_import_references_the_runtime_relocator() {
    if !mingw() {
        return;
    }
    let t = P::new();
    std::fs::write(t.path("v.def"), "LIBRARY v.dll\nEXPORTS\nvar DATA\n").unwrap();
    let output = Command::new("x86_64-w64-mingw32-dlltool")
        .current_dir(t.dir.path())
        .args(["-d", "v.def", "-l", "libv.a"])
        .output()
        .unwrap();
    assert!(output.status.success());
    gas(
        &t,
        "x86_64",
        "a",
        ".text\n.globl start\nstart: ret\n.globl _pei386_runtime_relocator\n_pei386_runtime_relocator: ret\n\
         .data\n.quad var\n",
    );
    gnu_link(&t, "x86_64", &["-e", "start", "-o", "a.exe", "a.o", "-L.", "-lv"]);
    let image = Image::read(&t.path("a.exe"));
    let text = image.section(".text").unwrap().rva;
    let rdata = image.section(".rdata").unwrap().rva;
    assert_eq!(image.word(rdata), u64::from(text + 1), "the relocator reference opens .rdata");
    assert_eq!((image.u32(rdata + 8), image.u32(rdata + 12), image.u32(rdata + 16)), (0, 0, 1), "v2 list header");
}

/// Severity: wrong-output (header size, every file offset). LLD sizes the
/// headers for the output sections that hold at least one chunk (empty or
/// not) plus `.reloc` (`Writer::finalizeAddresses`, after
/// `removeUnusedSections`, before `removeEmptySections`); bald's estimate
/// is larger. Repro: GNU as object `start: ret`, `.data: .quad start`, and
/// ten one-byte sections `.s1`..`.s10` -> `ld.lld -m i386pep -e start`
/// (LLD 23): 15 output sections, SizeOfHeaders 0x400 (`.text` at file
/// offset 0x400); bald: the same 15 sections but SizeOfHeaders 0x600, so
/// every raw pointer moves by 0x200. lld-link on the same object (11
/// extra sections, 14 output sections) shows it too: LLD 0x400, bald
/// 0x600; LLD only reaches 0x600 at 17 counted sections. Offending code:
/// `section_count`/`nsec_hint` in crates/bald-pe-image-layout/src/layout.rs
/// (counts canonical output sections LLD never created, plus one).
#[test]
fn ld_lld_mingw_header_size_counts_lld_sections() {
    if !mingw() {
        return;
    }
    let t = P::new();
    let mut source = String::from(".text\n.globl start\nstart: ret\n.data\n.quad start\n");
    for index in 1..=10 {
        source.push_str(&format!(".section .s{index},\"dr\"\n.byte {index}\n"));
    }
    gas(&t, "x86_64", "h", &source);
    ld_lld(&t, &["-e", "start", "-o", "h.exe", "h.o"]);
    let image = Image::read(&t.path("h.exe"));
    assert_eq!(image.sections.len(), 15);
    let headers = u32_at(&image.bytes, image.optional() + 60);
    assert_eq!(headers, 0x400, "SizeOfHeaders");
}
