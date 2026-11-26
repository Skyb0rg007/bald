//! Assembled Mach-O dylib links by bald (fresh, or retained in one cache and
//! output) and the reference ld64.lld, and the image facts their tests
//! compare: defined addresses, symbol bodies and bind opcodes.

use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{le32, le64, segments, symbol_table};
use bald_test_support_macho::macho::{Md, ld64, objdump};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub(crate) const ARCHES: [&str; 2] = ["arm64", "x86_64"];

/// A section's `(address, size, file offset)` by `(segment, section)`.
pub(crate) type Sections = BTreeMap<(String, String), (u64, u64, u64)>;

pub(crate) struct Image {
    pub(crate) data: Vec<u8>,
    pub(crate) sections: Sections,
    /// The non-stab symbols' values, the last of a repeated name winning.
    pub(crate) symbols: BTreeMap<String, u64>,
}

impl Image {
    pub(crate) fn read(path: &Path) -> Self {
        let data = std::fs::read(path).unwrap();
        let sections = segments(&data)
            .into_iter()
            .flat_map(|segment| segment.sections)
            .map(|s| ((s.segment, s.name), (s.address, s.size, u64::from(s.file_offset))))
            .collect();
        let symbols =
            symbol_table(&data).into_iter().filter(|s| s.n_type & 0xe0 == 0).map(|s| (s.name, s.n_value)).collect();
        Image { data, sections, symbols }
    }

    /// The `size` bytes at `address`, in whichever section holds it.
    pub(crate) fn bytes(&self, address: u64, size: usize) -> &[u8] {
        let (start, _, offset) = self
            .sections
            .values()
            .find(|(start, extent, _)| *start <= address && address < start + extent)
            .unwrap_or_else(|| panic!("unmapped address {address:#x}"));
        let at = (offset + address - start) as usize;
        &self.data[at..at + size]
    }

    /// The first `name` symbol's address when it is defined in a section and
    /// lies inside one.
    pub(crate) fn defined_address(&self, name: &str) -> Option<u64> {
        let symbol = symbol_table(&self.data).into_iter().find(|s| s.n_type & 0xe0 == 0 && s.name == name)?;
        let inside = self.sections.values().any(|(base, length, _)| (*base..base + length).contains(&symbol.n_value));
        (symbol.n_type & 0x0e == 0x0e && symbol.n_sect != 0 && inside).then_some(symbol.n_value)
    }

    /// The first instruction bytes of defined `name`: 8 on arm64, 6 on x86-64.
    pub(crate) fn body(&self, name: &str) -> Option<Vec<u8>> {
        let address = self.defined_address(name)?;
        let width = if u32::from_le_bytes(self.data[4..8].try_into().unwrap()) == 0x0100_000c { 8 } else { 6 };
        let (base, _, offset) = self
            .sections
            .values()
            .find(|(base, size, _)| *base <= address && address + width <= base + size)
            .unwrap_or_else(|| panic!("{name} at {address:#x} is in no section"));
        let at = (offset + address - base) as usize;
        Some(self.data[at..at + width as usize].to_vec())
    }

    pub(crate) fn u64(&self, address: u64) -> u64 {
        le64(self.bytes(address, 8), 0)
    }

    pub(crate) fn u32(&self, address: u64) -> u32 {
        le32(self.bytes(address, 4), 0)
    }
}

/// `llvm-objdump --bind` and `--weak-bind` rows naming `symbol`, with each
/// address rewritten as its section and offset, sorted.
pub(crate) fn binding_program(path: &Path, symbol: &str) -> Vec<(&'static str, Vec<String>)> {
    let image = Image::read(path);
    let mut bindings = Vec::new();
    for option in ["--bind", "--weak-bind"] {
        for line in objdump(&["--macho", option], path).lines() {
            let mut words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
            if !words.iter().any(|word| word == symbol) {
                continue;
            }
            if let Some(address) = words.get(2).and_then(|word| word.strip_prefix("0x")) {
                let base = image.sections[&(words[0].clone(), words[1].clone())].0;
                let offset = u64::from_str_radix(address, 16).unwrap() - base;
                words = [vec![words[1].clone(), offset.to_string()], words[3..].to_vec()].concat();
            }
            bindings.push((option, words));
        }
    }
    bindings.sort();
    bindings
}

pub(crate) fn branch(arch: &str) -> &'static str {
    if arch == "arm64" { "bl" } else { "callq" }
}

/// A function body returning `value`.
pub(crate) fn returning(arch: &str, value: u32) -> String {
    if arch == "arm64" { format!("mov w0, #{value}\nret") } else { format!("movl ${value}, %eax\nret") }
}

#[derive(Default)]
pub(crate) struct DylibLinks {
    pub(crate) md: Md,
    serial: Cell<u32>,
}

impl DylibLinks {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn next(&self) -> u32 {
        self.serial.set(self.serial.get() + 1);
        self.serial.get()
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.md.path(name)
    }

    /// Assemble `source` for `<arch>-apple-macos11`.
    pub(crate) fn cc(&self, arch: &str, source: &str) -> PathBuf {
        let target = format!("{arch}-apple-macos11");
        self.md.compile(&["clang", "-target", &target], &format!("input-{}.s", self.next()), source, &[])
    }

    /// Assemble `source` into `<name>.o`, the same object each time.
    pub(crate) fn cc_named(&self, arch: &str, name: &str, source: &str) -> PathBuf {
        let target = format!("{arch}-apple-macos11");
        self.md.compile(&["clang", "-target", &target], &format!("{name}.s"), source, &[])
    }

    pub(crate) fn main(&self, arch: &str) -> PathBuf {
        self.cc(arch, ".text\n.globl _main\n_main:ret\n.subsections_via_symbols\n")
    }

    /// A TAPI v4 stub installed as `/<name>` for `arch`.
    pub(crate) fn stub(&self, arch: &str, name: &str, contents: &str) -> PathBuf {
        self.stub_for(&format!("{arch}-macos"), name, contents)
    }

    /// A TAPI v4 stub installed as `/<name>` for `targets` (unbracketed).
    pub(crate) fn stub_for(&self, targets: &str, name: &str, contents: &str) -> PathBuf {
        let path = self.path(&format!("{name}.tbd"));
        let text =
            format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ {targets} ]\ninstall-name: /{name}\n{contents}...\n");
        std::fs::write(&path, text).unwrap();
        path
    }

    /// `llvm-ar rcs` a new archive `name` of `members`.
    pub(crate) fn archive(&self, name: &str, members: &[&Path]) -> PathBuf {
        let path = self.path(name);
        let _ = std::fs::remove_file(&path);
        let output = Command::new("llvm-ar").arg("rcs").arg(&path).args(members).output().unwrap();
        assert!(output.status.success(), "llvm-ar: {}", String::from_utf8_lossy(&output.stderr));
        path
    }

    /// `linker <args>` with no cache, or with this directory's cache.
    pub(crate) fn run(&self, linker: &Path, args: &[&OsStr], cache: bool) -> Output {
        let mut command = Command::new(linker);
        if linker == bald_executable() {
            command.arg("--no-fork");
        }
        let store = if cache { self.path("cache").into_os_string() } else { "0".into() };
        command.env("BALD_CACHE", store).args(args).output().unwrap()
    }

    /// A macOS 11 `-dylib -no_deduplicate` link by ld64.lld (`reference`)
    /// or bald; a cached bald link is incremental and always writes
    /// `cached.dylib`.
    pub(crate) fn link(&self, arch: &str, objects: &[&Path], flags: &[&str], reference: bool, cache: bool) -> PathBuf {
        self.link_expecting(arch, objects, flags, reference, cache, true)
    }

    /// [`DylibLinks::link`] that must succeed when `success` and fail
    /// otherwise.
    pub(crate) fn link_expecting(
        &self,
        arch: &str,
        objects: &[&Path],
        flags: &[&str],
        reference: bool,
        cache: bool,
        success: bool,
    ) -> PathBuf {
        let path = self.path(&if cache { "cached.dylib".to_owned() } else { format!("image-{}.dylib", self.next()) });
        let linker = if reference { ld64() } else { bald_executable() };
        let mut args: Vec<&OsStr> = Vec::new();
        if !reference {
            args.push("--threads=1".as_ref());
        }
        args.extend(
            ["-arch", arch, "-dylib", "-platform_version", "macos", "11", "11", "-no_deduplicate"]
                .map(AsRef::<OsStr>::as_ref),
        );
        if cache {
            args.push("--incremental".as_ref());
        }
        args.extend(flags.iter().map(AsRef::<OsStr>::as_ref));
        args.extend(objects.iter().map(AsRef::<OsStr>::as_ref));
        args.extend(["-o".as_ref(), path.as_os_str()]);
        let output = self.run(&linker, &args, cache);
        assert_eq!(
            output.status.success(),
            success,
            "{} {flags:?} {objects:?}: {}",
            linker.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        path
    }

    /// bald's `-r` link of `objects` into `name`.
    pub(crate) fn partial(&self, arch: &str, objects: &[&Path], name: &str) -> PathBuf {
        let path = self.path(name);
        let mut args: Vec<&OsStr> =
            ["-arch", arch, "-platform_version", "macos", "11", "11", "-r"].map(AsRef::as_ref).to_vec();
        args.extend(objects.iter().map(AsRef::<OsStr>::as_ref));
        args.extend(["-o".as_ref(), path.as_os_str()]);
        let output = self.run(&bald_executable(), &args, false);
        assert!(output.status.success(), "bald -r {objects:?}: {}", String::from_utf8_lossy(&output.stderr));
        path
    }

    pub(crate) fn reference(&self, arch: &str, objects: &[&Path], flags: &[&str]) -> PathBuf {
        self.link(arch, objects, flags, true, false)
    }

    pub(crate) fn fresh(&self, arch: &str, objects: &[&Path], flags: &[&str]) -> PathBuf {
        self.link(arch, objects, flags, false, false)
    }

    /// bald's retained link with `--stats`.
    pub(crate) fn warm(&self, arch: &str, objects: &[&Path], flags: &[&str]) -> PathBuf {
        self.link(arch, objects, &[flags, &["--stats"]].concat(), false, true)
    }
}
