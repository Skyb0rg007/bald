//! Assembly-to-image links with bald and the reference lld-link, and an
//! independent PE32/PE32+ reader for their images.

use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use bald_test_support_pe::coff_object::{READ, RawSection, RawSymbol, TEXT, coff_object, section, sym};
use bald_test_support_pe::pe::P;
use bald_test_support_pe::pe::bald_as_lld_link;
use bald_test_support_pe::pe::has;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Arch {
    X64,
    I386,
    Arm64,
}

pub(crate) const ARCHES: [Arch; 3] = [Arch::X64, Arch::I386, Arch::Arm64];

impl Arch {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Arch::X64 => "x86_64",
            Arch::I386 => "i686",
            Arch::Arm64 => "aarch64",
        }
    }
    pub(crate) fn prefix(self) -> &'static str {
        if self == Arch::I386 { "_" } else { "" }
    }
    pub(crate) fn width(self) -> usize {
        if self == Arch::I386 { 4 } else { 8 }
    }
    pub(crate) fn word(self) -> &'static str {
        if self == Arch::I386 { ".long" } else { ".quad" }
    }
    fn machine(self) -> u16 {
        match self {
            Arch::X64 => 0x8664,
            Arch::I386 => 0x14c,
            Arch::Arm64 => 0xaa64,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Linker {
    Bald,
    Lld,
}

pub(crate) const LINKERS: [Linker; 2] = [Linker::Bald, Linker::Lld];

/// Tools every case needs, or a `skipping:` line.
pub(crate) fn available(extra: &[&str]) -> bool {
    for tool in ["clang", "llvm-ar"].iter().chain(extra) {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

pub(crate) struct Fixture {
    pub(crate) t: P,
    /// `BALD_CACHE` for the next links: `0` unless a case sets a store.
    pub(crate) cache: Option<PathBuf>,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Fixture { t: P::new(), cache: None }
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.t.path(name)
    }

    pub(crate) fn command(&self, linker: Linker) -> Command {
        let mut command = match linker {
            Linker::Bald => bald_as_lld_link(self.t.dir.path()),
            Linker::Lld => Command::new(reference_lld_path(Flavor::LldLink)),
        };
        command.current_dir(self.t.dir.path()).env("DEBUGINFOD_URLS", "");
        match &self.cache {
            Some(cache) => command.env("BALD_CACHE", cache),
            None => command.env("BALD_CACHE", "0"),
        };
        command
    }

    /// Run `program` in the fixture directory; it must succeed.
    pub(crate) fn tool<S: AsRef<OsStr>>(&self, program: &str, args: &[S]) -> Output {
        let output = Command::new(program).current_dir(self.t.dir.path()).args(args).output().unwrap();
        assert!(output.status.success(), "{program}: {}", String::from_utf8_lossy(&output.stderr));
        output
    }

    /// Assemble `source` with clang for `arch` into `<name>.obj`.
    pub(crate) fn cc(&self, name: &str, source: &str, arch: Arch) -> PathBuf {
        let path = self.path(&format!("{name}.s"));
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("obj");
        let target = format!("{}-pc-windows-msvc", arch.name());
        let args: [&OsStr; 6] =
            ["-target".as_ref(), target.as_ref(), "-c".as_ref(), path.as_ref(), "-o".as_ref(), object.as_ref()];
        self.tool("clang", &args);
        object
    }

    /// A `ret` at `entry` (decorated on i386), followed by `extra`.
    pub(crate) fn entry(&self, arch: Arch, extra: &str) -> PathBuf {
        let prefix = arch.prefix();
        self.cc(
            &format!("entry-{}", arch.name()),
            &format!(".text\n.globl {prefix}entry\n{prefix}entry:ret\n{extra}"),
            arch,
        )
    }

    /// A one-member library of a short import object: `kind` 0 is code, 1
    /// data and 2 const, imported by name.
    pub(crate) fn imp(&self, name: &str, dll: &str, arch: Arch, kind: u16) -> PathBuf {
        let names = format!("{name}\0{dll}\0");
        let object = self.path(&format!("{dll}-{}.obj", name.replace('@', "_")));
        let mut bytes = Vec::new();
        for half in [0u16, 0xffff, 0, arch.machine()] {
            bytes.extend(half.to_le_bytes());
        }
        bytes.extend(0u32.to_le_bytes());
        bytes.extend((names.len() as u32).to_le_bytes());
        bytes.extend(0u16.to_le_bytes());
        bytes.extend((4 | kind).to_le_bytes());
        bytes.extend(names.as_bytes());
        std::fs::write(&object, bytes).unwrap();
        let library = object.with_extension("lib");
        let args: [&OsStr; 3] = ["rcs".as_ref(), library.as_ref(), object.as_ref()];
        self.tool("llvm-ar", &args);
        library
    }

    /// Link `name.exe` entered at `entry`; returns the image (when linked) and
    /// the linker's output.
    pub(crate) fn try_link<I: AsRef<OsStr>>(
        &self,
        linker: Linker,
        name: &str,
        inputs: &[I],
        flags: &[&str],
    ) -> (Option<Image>, Output) {
        let out = self.path(&format!("{name}.exe"));
        let output = self
            .command(linker)
            .args(["/entry:entry", "/subsystem:console", "/safeseh:no"])
            .arg(format!("/out:{}", out.display()))
            .args(flags)
            .args(inputs)
            .output()
            .unwrap();
        (output.status.success().then(|| Image::read(&out)), output)
    }

    pub(crate) fn link<I: AsRef<OsStr>>(
        &self,
        linker: Linker,
        name: &str,
        inputs: &[I],
        flags: &[&str],
    ) -> (Image, String) {
        let (image, output) = self.try_link(linker, name, inputs, flags);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (image.unwrap_or_else(|| panic!("{linker:?} {name}: {stderr}")), stderr)
    }

    pub(crate) fn link_fails<I: AsRef<OsStr>>(
        &self,
        linker: Linker,
        name: &str,
        inputs: &[I],
        flags: &[&str],
    ) -> String {
        let (image, output) = self.try_link(linker, name, inputs, flags);
        assert!(image.is_none(), "{linker:?} {name} linked");
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    /// A `.debug$S` global `v` of type int at `symbol`.
    pub(crate) fn debug(symbol: &str) -> String {
        format!(
            ".section .debug$S,\"dr\"\n.long 4\n.long 0xf1,16\n.short 14,0x110d\n.long 0x74\n.secrel32 {symbol}\n.secidx {symbol}\n.asciz \"v\"\n"
        )
    }

    /// Link with a full PDB and dump its symbols, globals and publics.
    pub(crate) fn pdb<I: AsRef<OsStr>>(
        &self,
        linker: Linker,
        name: &str,
        inputs: &[I],
        flags: &[&str],
    ) -> (Image, String, String) {
        let pdb = format!("/pdb:{name}.pdb");
        let mut all = vec!["/debug:full", pdb.as_str()];
        all.extend_from_slice(flags);
        let (image, log) = self.link(linker, name, inputs, &all);
        let dump = self.tool("llvm-pdbutil", &["dump", "-symbols", "-globals", "-publics", &format!("{name}.pdb")]);
        (image, String::from_utf8_lossy(&dump.stdout).into_owned(), log)
    }
}

/// The first `llvm-pdbutil` record named `name` whose next line starts with
/// `field = `: that field's value and the record's `addr = section:offset`.
pub(crate) fn record(dump: &str, name: &str, field: &str) -> Option<(String, u16, u32)> {
    let quoted = format!("`{name}`");
    let lines: Vec<&str> = dump.lines().collect();
    lines.windows(2).find_map(|pair| {
        let rest = pair[1].trim().strip_prefix(&format!("{field} = "))?;
        if !pair[0].trim_end().ends_with(&quoted) {
            return None;
        }
        let value = rest.split(", ").next().unwrap();
        let (section, offset) = rest.rsplit_once("addr = ")?.1.split_once(':')?;
        Some((value.to_owned(), section.parse().ok()?, offset.trim().parse().ok()?))
    })
}

pub(crate) fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u16_at(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()))
}

/// A little-endian value of up to eight bytes.
pub(crate) fn le(bytes: &[u8]) -> u64 {
    assert!(bytes.len() <= 8);
    bytes.iter().rev().fold(0, |value, &byte| value << 8 | u64::from(byte))
}

pub(crate) struct Section {
    pub(crate) name: Vec<u8>,
    pub(crate) rva: u32,
    pub(crate) size: u32,
    pub(crate) raw: u32,
    pub(crate) offset: u32,
    pub(crate) characteristics: u32,
}

pub(crate) struct Image {
    pub(crate) data: Vec<u8>,
    pub(crate) base: u64,
    pub(crate) entry: u32,
    /// The optional header's offset in the file.
    pub(crate) optional: usize,
    pub(crate) pe32: bool,
    directories: usize,
    pub(crate) sections: Vec<Section>,
    /// The image as a loader maps it, after [`Image::load`]: headers and each
    /// section's raw bytes at their RVAs in `SizeOfImage` zeroed bytes.
    pub(crate) memory: Vec<u8>,
}

impl Image {
    pub(crate) fn read(path: &Path) -> Self {
        let data = std::fs::read(path).unwrap();
        let pe = u32_at(&data, 60) as usize;
        let optional = pe + 24;
        let pe32 = u16_at(&data, optional) == 0x10b;
        let base = if pe32 { u64::from(u32_at(&data, optional + 28)) } else { le(&data[optional + 24..optional + 32]) };
        let sections = (0..u16_at(&data, pe + 6))
            .map(|index| {
                let at = optional + u16_at(&data, pe + 20) + index * 40;
                let name = &data[at..at + 8];
                Section {
                    name: name[..name.iter().position(|&b| b == 0).unwrap_or(8)].to_vec(),
                    size: u32_at(&data, at + 8),
                    rva: u32_at(&data, at + 12),
                    raw: u32_at(&data, at + 16),
                    offset: u32_at(&data, at + 20),
                    characteristics: u32_at(&data, at + 36),
                }
            })
            .collect();
        Image {
            entry: u32_at(&data, optional + 16),
            optional,
            pe32,
            base,
            directories: optional + if pe32 { 96 } else { 112 },
            sections,
            data,
            memory: Vec::new(),
        }
    }

    /// [`Image::read`] with the loader's view in `memory`.
    pub(crate) fn load(path: &Path) -> Self {
        let mut image = Self::read(path);
        let size = u32_at(&image.data, image.optional + 56) as usize;
        let headers = u32_at(&image.data, image.optional + 60) as usize;
        image.memory = vec![0; size];
        image.memory[..headers].copy_from_slice(&image.data[..headers]);
        for section in &image.sections {
            let (rva, raw_size, raw) = (section.rva as usize, section.raw as usize, section.offset as usize);
            assert!(raw + raw_size <= image.data.len() && rva + raw_size.max(section.size as usize) <= size);
            image.memory[rva..rva + raw_size].copy_from_slice(&image.data[raw..raw + raw_size]);
        }
        image
    }

    /// SectionAlignment.
    pub(crate) fn alignment(&self) -> u32 {
        u32_at(&self.data, self.optional + 32)
    }

    /// The file offset backing `size` bytes at `rva`.
    pub(crate) fn backing(&self, rva: u32, size: u32) -> u32 {
        let section = self.sections.iter().find(|s| s.rva <= rva && rva + size <= s.rva + s.raw);
        section.map(|s| s.offset + rva - s.rva).unwrap_or_else(|| panic!("unbacked RVA {rva:#x}/{size}"))
    }

    /// The `width`-byte value at `rva` of the loaded image.
    pub(crate) fn integer(&self, rva: u32, width: usize) -> u64 {
        le(&self.memory[rva as usize..rva as usize + width])
    }

    /// The pointer-sized value at `rva` of the loaded image.
    pub(crate) fn pointer_at(&self, rva: u32) -> u64 {
        self.integer(rva, if self.pe32 { 4 } else { 8 })
    }

    /// The DLL and name (or `#ordinal`) each IAT slot of the loaded image
    /// imports, by slot RVA.
    pub(crate) fn slots(&self) -> BTreeMap<u32, (String, String)> {
        let (rva, size) = self.directory(1);
        assert!(size >= 20 && size % 20 == 0);
        let width = if self.pe32 { 4 } else { 8 };
        let string = |at: u64| {
            let bytes = &self.memory[at as usize..];
            String::from_utf8_lossy(&bytes[..bytes.iter().position(|&byte| byte == 0).unwrap()]).into_owned()
        };
        let mut result = BTreeMap::new();
        for at in (rva..rva + size).step_by(20) {
            let [lookup, _, _, name, iat] = [0, 4, 8, 12, 16].map(|field| self.integer(at + field, 4) as u32);
            if [lookup, name, iat] == [0; 3] {
                assert_eq!(at + 20, rva + size);
                return result;
            }
            let dll = string(u64::from(name));
            for index in 0.. {
                let value = self.pointer_at(lookup + index * width);
                if value == 0 {
                    break;
                }
                let symbol =
                    if value >> (width * 8 - 1) != 0 { format!("#{}", value & 0xffff) } else { string(value + 2) };
                assert!(result.insert(iat + index * width, (dll.clone(), symbol)).is_none());
            }
        }
        panic!("unterminated import directory")
    }

    /// Apply the base relocations to the loaded image for a load `delta`
    /// bytes above the base.
    pub(crate) fn rebase(&mut self, delta: u64) {
        let (mut rva, size) = self.directory(5);
        let end = rva + size;
        while rva < end {
            let (page, length) = (self.integer(rva, 4) as u32, self.integer(rva + 4, 4) as u32);
            assert!(length >= 8 && length % 2 == 0 && rva + length <= end);
            for at in (rva + 8..rva + length).step_by(2) {
                let entry = self.integer(at, 2) as u32;
                let (kind, site) = (entry >> 12, page + (entry & 4095));
                let width = match kind {
                    0 => continue,
                    2 => 2,
                    3 => 4,
                    10 => 8,
                    _ => panic!("base relocation type {kind}"),
                };
                let value = self.integer(site, width).wrapping_add(delta);
                self.memory[site as usize..site as usize + width].copy_from_slice(&value.to_le_bytes()[..width]);
            }
            rva += length;
        }
        assert_eq!(rva, end);
        self.base += delta;
    }

    pub(crate) fn at(&self, rva: u32) -> usize {
        self.sections
            .iter()
            .find(|s| s.rva <= rva && rva < s.rva + s.size.min(s.raw))
            .map(|s| (s.offset + rva - s.rva) as usize)
            .unwrap_or_else(|| panic!("unmapped RVA {rva:#x}"))
    }

    pub(crate) fn bytes(&self, rva: u32, size: usize) -> &[u8] {
        let at = self.at(rva);
        &self.data[at..at + size]
    }

    pub(crate) fn u32(&self, rva: u32) -> u32 {
        u32_at(self.bytes(rva, 4), 0)
    }

    /// The NUL-terminated string at `rva`.
    pub(crate) fn string(&self, rva: u32) -> Vec<u8> {
        let at = self.at(rva);
        let end = self.data[at..].iter().position(|&b| b == 0).expect("unterminated string");
        self.data[at..at + end].to_vec()
    }

    /// The export table's names in name-pointer order, each with its target RVA.
    pub(crate) fn export_entries(&self) -> Vec<(Vec<u8>, u32)> {
        let (rva, _) = self.directory(0);
        let (functions, names, ordinals) = (self.u32(rva + 28), self.u32(rva + 32), self.u32(rva + 36));
        (0..self.u32(rva + 24))
            .map(|index| {
                let ordinal = u32::from(u16::from_le_bytes(self.bytes(ordinals + index * 2, 2).try_into().unwrap()));
                (self.string(self.u32(names + index * 4)), self.u32(functions + ordinal * 4))
            })
            .collect()
    }

    /// Every import as (DLL, name), an ordinal import's name as `#N`.
    pub(crate) fn import_entries(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let (rva, _) = self.directory(1);
        let width = if self.pe32 { 4 } else { 8 };
        let mut entries = Vec::new();
        for descriptor in 0..self.imports() as u32 {
            let row = rva + descriptor * 20;
            let (lookup, module) = (self.u32(row), self.string(self.u32(row + 12)));
            for value in (0..).map(|index| le(self.bytes(lookup + index * width as u32, width))) {
                if value == 0 {
                    break;
                }
                let name = if value >> (width * 8 - 1) != 0 {
                    format!("#{}", value & 0xffff).into_bytes()
                } else {
                    self.string(value as u32 + 2)
                };
                entries.push((module.clone(), name));
            }
        }
        entries
    }

    pub(crate) fn find(&self, name: &[u8]) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// A section's initialized bytes.
    pub(crate) fn section(&self, name: &[u8]) -> &[u8] {
        let section = self.find(name).unwrap_or_else(|| panic!("no section {}", String::from_utf8_lossy(name)));
        let at = section.offset as usize;
        &self.data[at..at + section.size.min(section.raw) as usize]
    }

    /// The 1-based section number and offset holding `rva`.
    pub(crate) fn coordinate(&self, rva: u32) -> (u16, u32) {
        self.sections
            .iter()
            .enumerate()
            .find(|(_, s)| s.rva <= rva && rva < s.rva + s.size)
            .map(|(index, s)| (index as u16 + 1, rva - s.rva))
            .unwrap_or_else(|| panic!("no section for {rva:#x}"))
    }

    pub(crate) fn directory(&self, index: usize) -> (u32, u32) {
        let at = self.directories + index * 8;
        (u32_at(&self.data, at), u32_at(&self.data, at + 4))
    }

    /// The image's import descriptors.
    pub(crate) fn imports(&self) -> usize {
        let (rva, _) = self.directory(1);
        if rva == 0 {
            return 0;
        }
        (0..64).find(|i| self.bytes(rva + i * 20, 20).iter().all(|&b| b == 0)).expect("unterminated import directory")
            as usize
    }

    /// The RVA a pointer-sized value at the start of `.data` holds.
    pub(crate) fn data_pointer(&self, width: usize, index: usize) -> u32 {
        le(&self.section(b".data")[index * width..(index + 1) * width]).wrapping_sub(self.base) as u32
    }

    /// The first exported function's leading bytes.
    pub(crate) fn exported_code(&self, size: usize) -> &[u8] {
        let export = self.directory(0).0;
        assert_eq!(self.u32(export + 20), 1);
        let eat = self.u32(export + 28);
        self.bytes(self.u32(eat), size)
    }

    /// Destinations of every `e8` rel32 call in `.text`.
    pub(crate) fn x86_calls(&self) -> Vec<u32> {
        let text = self.find(b".text").unwrap();
        let body = self.bytes(text.rva, text.size as usize);
        (0..body.len() - 4)
            .filter(|&i| body[i] == 0xe8)
            .map(|i| {
                (text.rva as i64 + i as i64 + 5 + i64::from(i32::from_le_bytes(body[i + 1..i + 5].try_into().unwrap())))
                    as u32
            })
            .collect()
    }
}

impl Fixture {
    /// Write a COFF object of `sections` and `symbols` as `<name>.obj`.
    pub(crate) fn object(&self, name: &str, sections: &[RawSection], symbols: &[RawSymbol], machine: u16) -> PathBuf {
        let path = self.path(&format!("{name}.obj"));
        std::fs::write(&path, coff_object(sections, symbols, machine)).unwrap();
        path
    }

    /// An AMD64 `ret` at `entry`.
    pub(crate) fn raw_entry(&self) -> PathBuf {
        self.object("entry", &[section(".text", b"\xc3", TEXT, &[])], &[sym("entry", 0, 1, 2)], 0x8664)
    }

    /// `.rdata` holding a `kind` relocation of `width` bytes, with `addend`,
    /// to `name`.
    pub(crate) fn raw_reference(&self, name: &str, machine: u16, addend: u64, kind: u16, width: usize) -> PathBuf {
        let body = &addend.to_le_bytes()[..width];
        self.object("reference", &[section(".rdata", body, READ, &[(0, 0, kind)])], &[sym(name, 0, 0, 2)], machine)
    }

    /// Link raw objects into `bald.exe` or `lld.exe` with `/nodefaultlib` and
    /// `/opt:noref` before `flags`; `success` says whether it must link. A
    /// failure must not panic. Returns the image and the linker's stderr.
    pub(crate) fn raw_link(
        &self,
        linker: Linker,
        inputs: &[&PathBuf],
        flags: &[&str],
        success: bool,
    ) -> (Option<Image>, String) {
        let name = if linker == Linker::Bald { "bald" } else { "lld" };
        let all = [&["/nodefaultlib", "/opt:noref"][..], flags].concat();
        let (image, output) = self.try_link(linker, name, inputs, &all);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(image.is_some(), success, "{linker:?} {flags:?}: {stderr}");
        assert!(!stderr.contains("panicked"), "{stderr}");
        (image, stderr)
    }

    pub(crate) fn raw(&self, linker: Linker, inputs: &[&PathBuf], flags: &[&str]) -> Image {
        self.raw_link(linker, inputs, flags, true).0.unwrap()
    }

    pub(crate) fn raw_fails(&self, linker: Linker, inputs: &[&PathBuf], flags: &[&str]) -> String {
        self.raw_link(linker, inputs, flags, false).1
    }
}

impl Image {
    pub(crate) fn address(&self, name: &[u8]) -> u64 {
        self.base + u64::from(self.find(name).unwrap().rva)
    }

    /// The pointer (of up to eight bytes) at the start of `.rdata`.
    pub(crate) fn pointer(&self) -> u64 {
        let rdata = self.section(b".rdata");
        le(&rdata[..rdata.len().min(8)])
    }
}

/// `object` with its one symbol named `old` renamed to `new` through a new
/// string-table entry.
pub(crate) fn rename_symbol(object: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let mut data = object.to_vec();
    let (symbols, count) = (u32_at(&data, 8) as usize, u32_at(&data, 12) as usize);
    let strings = symbols + count * 18;
    let added = (data.len() - strings) as u32;
    let mut found = 0;
    for at in (0..count).map(|index| symbols + index * 18) {
        let name = if u32_at(&data, at) == 0 {
            let start = strings + u32_at(&data, at + 4) as usize;
            &data[start..start + data[start..].iter().position(|&b| b == 0).unwrap()]
        } else {
            let short = &data[at..at + 8];
            &short[..short.iter().position(|&b| b == 0).unwrap_or(8)]
        };
        if name == old {
            data[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
            data[at + 4..at + 8].copy_from_slice(&added.to_le_bytes());
            found += 1;
        }
    }
    assert_eq!(found, 1, "{}", String::from_utf8_lossy(old));
    data.extend(new);
    data.push(0);
    let length = (data.len() - strings) as u32;
    data[strings..strings + 4].copy_from_slice(&length.to_le_bytes());
    data
}

/// `mov eax, value; ret`.
pub(crate) fn returns(value: u32) -> Vec<u8> {
    [&[0xb8][..], &value.to_le_bytes(), &[0xc3]].concat()
}

/// An AMD64 object whose byte-named `definitions` each return their value
/// ([`returns`]): all in one `.text`, or with `comdat` each in its own
/// any-selection COMDAT. With `imported`, each definition instead calls
/// through that undefined `__imp_` pointer.
pub(crate) fn byte_object(path: &Path, definitions: &[(&[u8], u32)], imported: Option<&[u8]>, comdat: bool) {
    let mut table = (Vec::new(), vec![0u8; 4]);
    let mut headers = Vec::new();
    let mut payload = Vec::new();
    let count = if comdat { definitions.len() } else { 1 };
    let mut cursor = 20 + 40 * count as u32;
    fn symbol(table: &mut (Vec<u8>, Vec<u8>), name: &[u8], value: u32, number: i16, class: u8, aux: u8) {
        let (symbols, strings) = table;
        symbols.extend(0u32.to_le_bytes());
        symbols.extend((strings.len() as u32).to_le_bytes());
        strings.extend(name);
        strings.push(0);
        symbols.extend(value.to_le_bytes());
        symbols.extend(number.to_le_bytes());
        symbols.extend(if class == 2 { 0x20u16 } else { 0 }.to_le_bytes());
        symbols.extend([class, aux]);
    }
    let header = |size: u32, raw: u32, relocations: u32, count: u16, chars: u32| {
        let mut row = b".text\0\0\0".to_vec();
        for value in [0, 0, size, raw, relocations, 0] {
            row.extend(u32::to_le_bytes(value));
        }
        row.extend(count.to_le_bytes());
        row.extend(0u16.to_le_bytes());
        row.extend(chars.to_le_bytes());
        row
    };
    if comdat {
        for (index, &(name, value)) in (1..).zip(definitions) {
            let code = returns(value);
            headers.extend(header(code.len() as u32, cursor, 0, 0, 0x6050_1020));
            cursor += code.len() as u32;
            symbol(&mut table, b".text", 0, index, 3, 1);
            table.0.extend((code.len() as u32).to_le_bytes());
            table.0.extend([0; 10]);
            table.0.extend([2, 0, 0, 0]);
            symbol(&mut table, name, 0, index, 2, 0);
            payload.extend(code);
        }
    } else {
        let mut code = Vec::new();
        for &(name, value) in definitions {
            symbol(&mut table, name, code.len() as u32, 1, 2, 0);
            code.extend(if imported.is_some() { b"\xff\x15\0\0\0\0\xc3".to_vec() } else { returns(value) });
        }
        let mut relocation = Vec::new();
        if let Some(imported) = imported {
            symbol(&mut table, imported, 0, 0, 2, 0);
            relocation.extend(2u32.to_le_bytes());
            relocation.extend((definitions.len() as u32).to_le_bytes());
            relocation.extend(4u16.to_le_bytes());
        }
        let relocations = if relocation.is_empty() { 0 } else { cursor + code.len() as u32 };
        headers.extend(header(code.len() as u32, cursor, relocations, u16::from(imported.is_some()), 0x6050_0020));
        cursor += (code.len() + relocation.len()) as u32;
        payload.extend(code);
        payload.extend(relocation);
    }
    let (symbols, mut strings) = table;
    let length = strings.len() as u32;
    strings[..4].copy_from_slice(&length.to_le_bytes());
    let mut file = Vec::new();
    for half in [0x8664, count as u16] {
        file.extend(u16::to_le_bytes(half));
    }
    for word in [0, cursor, (symbols.len() / 18) as u32] {
        file.extend(u32::to_le_bytes(word));
    }
    file.extend([0; 4]);
    for part in [headers, payload, symbols, strings] {
        file.extend(part);
    }
    std::fs::write(path, file).unwrap();
}
