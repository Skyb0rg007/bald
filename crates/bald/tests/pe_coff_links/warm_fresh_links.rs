//! Links by bald (under its lld-link, MinGW and GNU PE frontends) and the
//! reference lld-link in one scratch directory, warm incremental links
//! checked against fresh ones, and a loader's view of their images.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::has;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub(crate) struct Twins {
    pub(crate) links: AsmLinks,
    /// Variables every link runs with.
    pub(crate) env: Vec<(&'static str, PathBuf)>,
}

impl Twins {
    /// A scratch directory when clang, `tools` and the reference lld-link
    /// exist, or `None` after a `skipping:` line.
    pub(crate) fn new(tools: &[&str]) -> Option<Self> {
        for tool in ["clang"].iter().chain(tools) {
            if !has(tool) {
                eprintln!("skipping: {tool} missing");
                return None;
            }
        }
        if !reference_lld_path(Flavor::LldLink).is_file() {
            eprintln!("skipping: reference lld-link missing");
            return None;
        }
        Some(Twins { links: AsmLinks::new(), env: Vec::new() })
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.links.path(name)
    }

    /// Assemble `source` for `<arch>-windows-msvc` into `<name>.o`.
    pub(crate) fn obj(&self, name: &str, source: &str, arch: &str) -> String {
        self.links.obj_for(name, &format!("{arch}-windows-msvc"), &[], source)
    }

    /// bald under the frontend `name` selects (`lld-link`, `ld.lld`, `bald`).
    pub(crate) fn bald(&self, name: &str) -> PathBuf {
        self.links.bald(name)
    }

    pub(crate) fn lld_link(&self) -> PathBuf {
        reference_lld_path(Flavor::LldLink)
    }

    /// `linker <args>` writing `output`; bald runs with `--no-fork
    /// --threads=1`, and when `warm` with `--stats`, an incremental request
    /// and the directory's cache.
    pub(crate) fn link(&self, linker: &Path, args: &[&str], output: &str, warm: bool) -> Output {
        let lld_link = linker.file_stem().is_some_and(|stem| stem == "lld-link");
        let mut command = Command::new(linker);
        command.current_dir(self.path("")).env("BALD_CACHE", "0").envs(self.env.iter().cloned());
        if linker.starts_with(self.path("")) {
            command.args(["--no-fork", "--threads=1"]);
        }
        if warm {
            command.env("BALD_CACHE", self.path("cache"));
            command.args(["--stats", if lld_link { "/incremental" } else { "--incremental" }]);
        }
        command.args(args);
        if lld_link {
            command.arg(format!("/out:{output}"));
        } else {
            command.args(["-o", output]);
        }
        command.output().unwrap()
    }

    pub(crate) fn link_ok(&self, linker: &Path, args: &[&str], output: &str) {
        let result = self.link(linker, args, output, false);
        assert!(result.status.success(), "{} {args:?}: {}", linker.display(), String::from_utf8_lossy(&result.stderr));
    }

    /// A warm link of bald `linker` into `out` and a fresh incremental one
    /// into `fresh/out`, each succeeding exactly when `success`: on success
    /// with the same bytes, on failure leaving an earlier `out` as it was.
    /// The warm link's stderr.
    pub(crate) fn compare(&self, linker: &Path, args: &[&str], success: bool) -> String {
        let lld_link = linker.file_stem().is_some_and(|stem| stem == "lld-link");
        std::fs::create_dir_all(self.path("fresh")).unwrap();
        let before = std::fs::read(self.path("out")).ok();
        let warm = self.link(linker, args, "out", true);
        let incremental = if lld_link { "/incremental" } else { "--incremental" };
        let fresh_args = fresh(args, &self.path("fresh"));
        let fresh_args: Vec<&str> = fresh_args.iter().map(String::as_str).chain([incremental]).collect();
        let fresh = self.link(linker, &fresh_args, "fresh/out", false);
        let log = String::from_utf8_lossy(&warm.stderr).into_owned();
        assert_eq!(warm.status.success(), success, "warm {args:?}: {log}");
        assert_eq!(fresh.status.success(), success, "fresh {args:?}: {}", String::from_utf8_lossy(&fresh.stderr));
        let after = std::fs::read(self.path("out")).ok();
        if success {
            assert!(after == std::fs::read(self.path("fresh/out")).ok(), "{args:?}: warm output differs from fresh");
        } else if before.is_some() && after.is_some() {
            assert!(after == before, "{args:?}: a failed warm link changed out");
        }
        log
    }
}

/// `args` with a `/pdb:` file moved into `fresh`.
fn fresh(args: &[&str], fresh: &Path) -> Vec<String> {
    args.iter()
        .map(|arg| match arg.strip_prefix("/pdb:") {
            Some(pdb) => format!("/pdb:{}", fresh.join(Path::new(pdb).file_name().unwrap()).display()),
            None => (*arg).to_owned(),
        })
        .collect()
}

/// A PE image as a loader maps it: headers and each section's raw bytes at
/// their RVAs in a zeroed image of `SizeOfImage` bytes.
pub(crate) struct Loaded {
    pub(crate) data: Vec<u8>,
    pub(crate) memory: Vec<u8>,
    pub(crate) base: u64,
    pub(crate) wide: bool,
    pub(crate) alignment: u32,
    /// Name, virtual size, RVA, raw size and file offset of each section.
    pub(crate) sections: Vec<(Vec<u8>, u32, u32, u32, u32)>,
    directories: usize,
}

fn word(bytes: &[u8], at: usize, width: usize) -> u64 {
    bytes[at..at + width].iter().rev().fold(0, |value, &byte| value << 8 | u64::from(byte))
}

impl Loaded {
    pub(crate) fn read(path: &Path) -> Self {
        let data = std::fs::read(path).unwrap();
        let nt = word(&data, 60, 4) as usize;
        let optional = nt + 24;
        let wide = word(&data, optional, 2) == 0x20b;
        let base = if wide { word(&data, optional + 24, 8) } else { word(&data, optional + 28, 4) };
        let size = word(&data, optional + 56, 4) as usize;
        let headers = word(&data, optional + 60, 4) as usize;
        let mut memory = vec![0; size];
        memory[..headers].copy_from_slice(&data[..headers]);
        let table = optional + word(&data, nt + 20, 2) as usize;
        let sections: Vec<_> = (0..word(&data, nt + 6, 2) as usize)
            .map(|index| {
                let row = table + index * 40;
                let name = data[row..row + 8].iter().copied().take_while(|&byte| byte != 0).collect();
                let [virtual_size, rva, raw_size, raw] = [8, 12, 16, 20].map(|at| word(&data, row + at, 4) as u32);
                (name, virtual_size, rva, raw_size, raw)
            })
            .collect();
        for &(_, virtual_size, rva, raw_size, raw) in &sections {
            let (rva, raw_size, raw) = (rva as usize, raw_size as usize, raw as usize);
            assert!(raw + raw_size <= data.len() && rva + raw_size.max(virtual_size as usize) <= size);
            memory[rva..rva + raw_size].copy_from_slice(&data[raw..raw + raw_size]);
        }
        let alignment = word(&data, optional + 32, 4) as u32;
        Loaded { data, memory, base, wide, alignment, sections, directories: optional + if wide { 112 } else { 96 } }
    }

    pub(crate) fn section(&self, name: &[u8]) -> (u32, u32, u32, u32) {
        let (_, virtual_size, rva, raw_size, raw) = self.sections.iter().find(|section| section.0 == name).unwrap();
        (*virtual_size, *rva, *raw_size, *raw)
    }

    pub(crate) fn directory(&self, index: usize) -> (u32, u32) {
        let at = self.directories + 8 * index;
        (word(&self.data, at, 4) as u32, word(&self.data, at + 4, 4) as u32)
    }

    /// The file offset backing `size` bytes at `rva`.
    pub(crate) fn offset(&self, rva: u32, size: u32) -> u32 {
        let backing = self.sections.iter().find(|&&(_, _, at, raw_size, _)| at <= rva && rva + size <= at + raw_size);
        backing.map(|&(_, _, at, _, raw)| raw + rva - at).unwrap_or_else(|| panic!("unbacked RVA {rva:#x}/{size}"))
    }

    /// The pointer-sized value at `rva`.
    pub(crate) fn pointer(&self, rva: u32) -> u64 {
        self.integer(rva, if self.wide { 8 } else { 4 })
    }

    pub(crate) fn integer(&self, rva: u32, width: usize) -> u64 {
        word(&self.memory, rva as usize, width)
    }

    /// The DLL and name (or `#ordinal`) each IAT slot imports, by slot RVA.
    pub(crate) fn imports(&self) -> BTreeMap<u32, (String, String)> {
        let (rva, size) = self.directory(1);
        assert!(size >= 20 && size % 20 == 0);
        let width = if self.wide { 8 } else { 4 };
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
                let value = self.pointer(lookup + index * width);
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

    /// Apply the base relocations for a load `delta` bytes above the base.
    pub(crate) fn rebase(&mut self, delta: u64) {
        let (mut rva, size) = self.directory(5);
        let end = rva + size;
        while rva < end {
            let (page, length) = (self.integer(rva, 4) as u32, self.integer(rva + 4, 4) as u32);
            assert!(length >= 8 && length % 2 == 0 && rva + length <= end);
            for at in (rva + 8..rva + length).step_by(2) {
                let entry = self.integer(at, 2) as u32;
                let (kind, site) = (entry >> 12, (page + (entry & 4095)) as usize);
                let width = match kind {
                    0 => continue,
                    2 => 2,
                    3 => 4,
                    10 => 8,
                    _ => panic!("base relocation type {kind}"),
                };
                let value = word(&self.memory, site, width).wrapping_add(delta);
                self.memory[site..site + width].copy_from_slice(&value.to_le_bytes()[..width]);
            }
            rva += length;
        }
        assert_eq!(rva, end);
        self.base += delta;
    }
}
