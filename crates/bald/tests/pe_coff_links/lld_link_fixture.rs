//! Assembly-to-image links with bald and the reference lld-link, and an
//! independent PE32/PE32+ reader for their images.

use bald_test_support_lld::Flavor;
use bald_test_support_lld::reference_lld_path;
use bald_test_support_pe::pe::P;
use bald_test_support_pe::pe::bald_as_lld_link;
use bald_test_support_pe::pe::has;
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
    directories: usize,
    pub(crate) sections: Vec<Section>,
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
            base,
            directories: optional + if pe32 { 96 } else { 112 },
            sections,
            data,
        }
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
