//! Mach-O links by bald and the reference ld64.lld from one scratch
//! directory, against TAPI text stubs instead of an SDK. Nothing here runs
//! the outputs, so the tests work on any host with clang.

use crate::image::{LoadCommand, MachoSection, Segment, Symbol, load_commands, segments, symbol_table};
use crate::macho::{Md, ld64};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_base::bald_executable;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const LC_MAIN: u32 = 0x8000_0028;
pub const N_GSYM: u8 = 0x20;
pub const N_FUN: u8 = 0x24;
pub const N_OSO: u8 = 0x66;

/// A linked image, read from its bytes.
pub struct Image {
    pub data: Vec<u8>,
}

impl Image {
    pub fn read(path: &Path) -> Self {
        Image { data: std::fs::read(path).unwrap() }
    }

    /// The raw bytes of each `cmd` load command, in order.
    pub fn commands(&self, cmd: u32) -> Vec<&[u8]> {
        load_commands(&self.data)
            .into_iter()
            .filter(|c| c.cmd == cmd)
            .map(|LoadCommand { offset, size, .. }| &self.data[offset..offset + size])
            .collect()
    }

    pub fn has_command(&self, cmd: u32) -> bool {
        !self.commands(cmd).is_empty()
    }

    pub fn segments(&self) -> Vec<Segment> {
        segments(&self.data)
    }

    pub fn segment(&self, name: &str) -> Option<Segment> {
        self.segments().into_iter().find(|s| s.name == name)
    }

    /// Each segment's `(maxprot, initprot)`.
    pub fn protections(&self) -> BTreeMap<String, (u32, u32)> {
        self.segments().into_iter().map(|s| (s.name, (s.maxprot, s.initprot))).collect()
    }

    /// Section `name` of the segment command `segment` (`""` in an object).
    pub fn section(&self, segment: &str, name: &str) -> Option<MachoSection> {
        self.segment(segment)?.sections.into_iter().find(|s| s.name == name)
    }

    pub fn sections(&self) -> Vec<MachoSection> {
        self.segments().into_iter().flat_map(|s| s.sections).collect()
    }

    /// The file offset of `address`, when it and the `width` bytes from it
    /// lie in one section.
    pub fn file_offset(&self, address: u64, width: u64) -> Option<usize> {
        let s = self.sections().into_iter().find(|s| s.address <= address && address + width <= s.address + s.size)?;
        Some((u64::from(s.file_offset) + address - s.address) as usize)
    }

    /// The `size` bytes at `address`, in whichever section holds it.
    pub fn bytes(&self, address: u64, size: usize) -> &[u8] {
        let at = self.file_offset(address, 1).unwrap_or_else(|| panic!("unmapped address {address:#x}"));
        &self.data[at..at + size]
    }

    pub fn u64(&self, address: u64) -> u64 {
        Le::get_at::<u64>(self.bytes(address, 8), 0)
    }

    pub fn u32(&self, address: u64) -> u32 {
        Le::get_at::<u32>(self.bytes(address, 4), 0)
    }

    /// The symbols that are not stabs.
    pub fn symbols(&self) -> BTreeMap<String, u64> {
        symbol_table(&self.data).into_iter().filter(|s| s.n_type & 0xe0 == 0).map(|s| (s.name, s.n_value)).collect()
    }

    pub fn has(&self, name: &str) -> bool {
        self.symbols().contains_key(name)
    }

    pub fn value(&self, name: &str) -> u64 {
        self.symbols()[name]
    }

    pub fn stabs(&self) -> Vec<Symbol> {
        symbol_table(&self.data).into_iter().filter(|s| s.n_type & 0xe0 != 0).collect()
    }

    /// The stabs of type `kind` naming `name`.
    pub fn stabs_of(&self, name: &str, kind: u8) -> Vec<Symbol> {
        self.stabs().into_iter().filter(|s| s.name == name && s.n_type == kind).collect()
    }

    pub fn header_flags(&self) -> u32 {
        Le::get_at::<u32>(&self.data, 24)
    }
}

/// A scratch directory of inputs, linked by bald (`--no-fork --threads=1`)
/// or ld64.lld as `-arch <arch> -platform_version macos 13 13` (or the
/// [`LldPairs::set_version`] version).
#[derive(Default)]
pub struct LldPairs {
    pub md: Md,
    serial: Cell<u32>,
    version: Cell<Option<&'static str>>,
}

impl LldPairs {
    pub fn new() -> Self {
        Self::default()
    }

    fn next(&self) -> u32 {
        self.serial.set(self.serial.get() + 1);
        self.serial.get()
    }

    /// Link later outputs for macOS `version` instead of 13.
    pub fn set_version(&self, version: &'static str) {
        self.version.set(Some(version));
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.md.path(name)
    }

    /// Assemble `source` for `<arch>-apple-macos11`.
    pub fn asm(&self, arch: &str, source: &str) -> PathBuf {
        self.cc(arch, source, &[], "s")
    }

    /// Compile `source` (extension `suffix`) for `<arch>-apple-macos11`.
    pub fn cc(&self, arch: &str, source: &str, flags: &[&str], suffix: &str) -> PathBuf {
        let target = format!("{arch}-apple-macos11");
        let name = format!("input{}.{suffix}", self.next());
        self.md.compile(&["clang", "-target", &target], &name, source, flags)
    }

    /// A TAPI v4 stub installed as `/usr/lib/libZ6.dylib` for `targets`,
    /// with `body` after its install name.
    fn stub_for(&self, targets: &str, body: &str) -> PathBuf {
        let path = self.path(&format!("lib{}.tbd", self.next()));
        let text = format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {targets} ]\ninstall-name: /usr/lib/libZ6.dylib\n{body}...\n"
        );
        std::fs::write(&path, text).unwrap();
        path
    }

    /// [`LldPairs::stub_for`] arm64 and x86_64 macOS.
    pub fn stub(&self, body: &str) -> PathBuf {
        self.stub_for("arm64-macos, x86_64-macos", body)
    }

    pub fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    /// Link with ld64.lld (`reference`) or bald, requiring `success`; the
    /// output path (when linked) and stderr.
    pub fn link(
        &self,
        arch: &str,
        reference: bool,
        inputs: &[&Path],
        flags: &[&str],
        success: bool,
    ) -> (Option<PathBuf>, String) {
        let out = self.path(&format!("output{}", self.next()));
        let mut command = if reference {
            Command::new(ld64())
        } else {
            let mut command = Command::new(bald_executable());
            command.args(["--no-fork", "--threads=1"]);
            command
        };
        let version = self.version.get().unwrap_or("13");
        let result = command
            .env("BALD_CACHE", "0")
            .args(["-arch", arch, "-platform_version", "macos", version, version])
            .args(flags)
            .args(inputs)
            .arg("-o")
            .arg(&out)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        let linker = if reference { "ld64.lld" } else { "bald" };
        assert_eq!(result.status.success(), success, "{linker} {arch} {flags:?} {inputs:?}:\n{stderr}");
        (success.then_some(out), stderr)
    }

    /// [`LldPairs::link`] that must succeed: the image and stderr.
    pub fn link_ok(&self, arch: &str, reference: bool, inputs: &[&Path], flags: &[&str]) -> (Image, String) {
        let (out, stderr) = self.link(arch, reference, inputs, flags, true);
        (Image::read(&out.unwrap()), stderr)
    }

    /// [`LldPairs::link`] that must fail, by bald and by ld64.lld.
    pub fn both_fail(&self, arch: &str, inputs: &[&Path], flags: &[&str]) {
        for reference in [false, true] {
            self.link(arch, reference, inputs, flags, false);
        }
    }

    /// The images bald and then ld64.lld link.
    pub fn both(&self, arch: &str, inputs: &[&Path], flags: &[&str]) -> [Image; 2] {
        [false, true].map(|reference| self.link_ok(arch, reference, inputs, flags).0)
    }
}
