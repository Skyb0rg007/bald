//! Archive selection after edits must agree with a fresh link.
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::read_at_vmaddr;
use bald_test_support_macho::macho::{have_tools, sym_addr};
use bald_test_support_pe::pe::{read_at_rva, readobj, tools};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn checked(output: Output) -> Output {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}
fn available(macho: bool) -> bool {
    let ready = if macho {
        cfg!(unix) && have_tools()
    } else {
        tools()
    } && Command::new("llvm-ar")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !ready {
        eprintln!(
            "skipping: archive selection needs clang and LLVM tools for {}",
            if macho { "Mach-O" } else { "PE" }
        );
    }
    ready
}
struct Project {
    dir: tempfile::TempDir,
    arch: &'static str,
    macho: bool,
    single_provider: bool,
}
impl Project {
    fn new(arch: &'static str, macho: bool) -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            arch,
            macho,
            single_provider: false,
        }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    fn function(&self, name: &str, value: u32, weak: bool) -> String {
        let prefix = if self.macho || self.arch == "i686" {
            "_"
        } else {
            ""
        };
        let name = format!("{prefix}{name}");
        let section = if weak && !self.macho {
            format!(".section .text${name},\"xr\",discard,{name}\n")
        } else {
            ".text\n".into()
        };
        let weak = if weak && self.macho {
            format!(".weak_definition {name}\n")
        } else {
            String::new()
        };
        let body = if self.arch == "arm64" || self.arch == "aarch64" {
            format!("mov w0,#{value}; ret")
        } else {
            format!("mov ${value},%eax; ret")
        };
        format!("{section}.globl {name}\n{weak}{name}: {body}\n")
    }
    fn object(&self, name: &str, source: &str) {
        let source = format!(
            "{source}{}",
            if self.macho {
                ".subsections_via_symbols\n"
            } else {
                ""
            }
        );
        std::fs::write(self.path(&format!("{name}.s")), source).unwrap();
        checked(
            Command::new("clang")
                .current_dir(self.dir.path())
                .args([
                    "-target",
                    &format!(
                        "{}-{}",
                        self.arch,
                        if self.macho {
                            "apple-macos14"
                        } else {
                            "pc-windows-msvc"
                        }
                    ),
                    "-c",
                    &format!("{name}.s"),
                    "-o",
                    &format!("{name}.o"),
                ])
                .output()
                .unwrap(),
        );
    }
    fn archive(&self, members: &[&str]) {
        let path = self.path("lib.a");
        if path.exists() {
            std::fs::remove_file(path).unwrap();
        }
        let mut command = Command::new("llvm-ar");
        command.current_dir(self.dir.path());
        if !self.macho {
            command.arg("--format=gnu");
        }
        checked(
            command
                .args(["rcs", "lib.a"])
                .args(members)
                .output()
                .unwrap(),
        );
        if self.single_provider {
            self.deduplicate_index();
        }
    }
    // LLVM 22's COFF writer indexes only the first provider of each name.
    // Model that index deterministically, including on older LLVM versions.
    fn deduplicate_index(&self) {
        let path = self.path("lib.a");
        let bytes = std::fs::read(&path).unwrap();
        let old_size: usize = std::str::from_utf8(&bytes[56..66])
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let count = u32::from_be_bytes(bytes[68..72].try_into().unwrap()) as usize;
        let mut names = 72 + 4 * count;
        let mut seen = std::collections::BTreeSet::new();
        let mut entries = Vec::new();
        for i in 0..count {
            let end = names + bytes[names..].iter().position(|&b| b == 0).unwrap();
            let name = &bytes[names..end];
            if seen.insert(name) {
                let offset = u32::from_be_bytes(bytes[72 + i * 4..76 + i * 4].try_into().unwrap());
                entries.push((name, offset));
            }
            names = end + 1;
        }
        let new_size = 4
            + entries.len() * 4
            + entries
                .iter()
                .map(|(name, _)| name.len() + 1)
                .sum::<usize>();
        let removed = old_size.next_multiple_of(2) - new_size.next_multiple_of(2);
        let mut rebuilt = bytes[..68].to_vec();
        rebuilt[56..66].copy_from_slice(format!("{new_size:<10}").as_bytes());
        rebuilt.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for &(_, offset) in &entries {
            rebuilt.extend_from_slice(&(offset - removed as u32).to_be_bytes());
        }
        for (name, _) in entries {
            rebuilt.extend_from_slice(name);
            rebuilt.push(0);
        }
        if new_size % 2 != 0 {
            rebuilt.push(b'\n');
        }
        rebuilt.extend_from_slice(&bytes[68 + old_size.next_multiple_of(2)..]);
        std::fs::write(path, rebuilt).unwrap();
    }
    fn link(&self, fresh: bool, all: bool) -> (PathBuf, String) {
        let image = self.path(if fresh { "fresh" } else { "out" });
        let mut cmd = Command::new(bald_executable());
        cmd.current_dir(self.dir.path())
            .args(["--no-fork", "--threads=1", "--stats"]);
        if self.macho {
            cmd.args([
                "--incremental",
                "-dylib",
                "-arch",
                self.arch,
                "-platform_version",
                "macos",
                "14",
                "14",
                "-install_name",
                "/archive.dylib",
                "-no_fixup_chains",
            ]);
            if all {
                cmd.arg("-all_load");
            }
            cmd.args(["-o"]).arg(&image);
        } else {
            cmd.args([
                "/incremental",
                "/nodefaultlib",
                "/safeseh:no",
                "/entry:entry",
                "/subsystem:console",
                "/export:foo",
            ])
            .arg(format!("/out:{}", image.display()));
        }
        let output = checked(
            cmd.args(["entry.o", "lib.a"])
                .env_remove("BALD_INTERNAL_TEST_PE_REPLACE")
                .env(
                    "BALD_CACHE",
                    if fresh {
                        PathBuf::from("0")
                    } else {
                        self.path("cache")
                    },
                )
                .output()
                .unwrap(),
        );
        (image, String::from_utf8(output.stderr).unwrap())
    }
    fn value(&self, image: &Path) -> u32 {
        let address = if self.macho {
            sym_addr(image, "_foo")
        } else {
            readobj(&["--coff-exports"], image)
                .split("Export {")
                .skip(1)
                .find(|block| block.lines().any(|line| line.trim() == "Name: foo"))
                .unwrap()
                .lines()
                .find_map(|line| line.trim().strip_prefix("RVA: 0x"))
                .map(|rva| u64::from_str_radix(rva, 16).unwrap())
                .unwrap()
        };
        let data = std::fs::read(image).unwrap();
        bald_test_support_incremental::constant_return_value(
            address,
            self.arch == "arm64" || self.arch == "aarch64",
            |address| {
                if self.macho {
                    read_at_vmaddr(&data, address, 8).unwrap().to_vec()
                } else {
                    read_at_rva(image, address, 8)
                }
            },
        )
    }
    fn agrees(&self, all: bool, expected: u32) -> String {
        let (cached, log) = self.link(false, all);
        let (fresh, _) = self.link(true, all);
        assert_eq!(self.value(&fresh), expected);
        assert_eq!(self.value(&cached), expected, "{}: {log}", self.arch);
        log
    }
    fn seed(&self, weak: bool, all: bool) {
        let call = if !self.macho {
            String::new()
        } else if self.arch == "arm64" {
            "bl _foo\n".into()
        } else {
            "callq _foo\n".into()
        };
        self.object(
            "entry",
            &(format!(".text\n.globl _unused_padding\n_unused_padding:\n.space 16384\n{call}")
                + &self.function("entry", 0, false)),
        );
        self.object("a", &self.function("foo", 41, weak));
        self.object("b", &self.function("foo", 42, weak));
        self.object("spare", &self.function("spare", 0, false));
        self.archive(if all {
            &["a.o", "b.o", "spare.o"]
        } else {
            &["a.o", "spare.o"]
        });
        self.agrees(all, 41);
    }
}

#[test]
fn macho_archive_reordering_reselects_weak_and_lazy_definitions() {
    if !available(true) {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        for all in [false, true] {
            let p = Project::new(arch, true);
            p.seed(all, all);
            if !all {
                p.archive(&["a.o", "b.o", "spare.o"]);
                p.agrees(false, 41);
            }
            p.archive(&["b.o", "a.o", "spare.o"]);
            p.agrees(all, 42);
            p.archive(&["a.o", "b.o", "spare.o"]);
            p.agrees(all, 41);
        }
    }
}
#[test]
fn macho_new_archive_member_can_replace_an_existing_provider() {
    if !available(true) {
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let p = Project::new(arch, true);
        p.seed(false, false);
        p.archive(&["b.o", "a.o", "spare.o"]);
        p.agrees(false, 42);
    }
}
#[test]
fn pe_archive_reordering_reselects_providers_even_with_symbol_edits() {
    if !available(false) {
        return;
    }
    for arch in ["x86_64", "aarch64", "i686"] {
        for edit in [false, true] {
            for single_provider in [false, true] {
                for weak in [false, true] {
                    let mut p = Project::new(arch, false);
                    p.single_provider = single_provider;
                    p.seed(weak, false);
                    p.archive(&["a.o", "b.o", "spare.o"]);
                    p.agrees(false, 41);
                    if edit {
                        p.object(
                            "a",
                            &(p.function("foo", 41, weak) + &p.function("added", 0, false)),
                        );
                    }
                    p.archive(&["b.o", "a.o", "spare.o"]);
                    p.agrees(false, 42);
                }
            }
        }
    }
}
#[test]
fn pe_new_comdat_archive_provider_can_replace_an_existing_provider() {
    if !available(false) {
        return;
    }
    for arch in ["x86_64", "aarch64", "i686"] {
        let p = Project::new(arch, false);
        p.seed(true, false);
        p.archive(&["b.o", "a.o", "spare.o"]);
        p.agrees(false, 42);
    }
}
#[test]
fn pe_archive_index_priority_is_proven_independently_of_member_order() {
    if !available(false) {
        return;
    }
    for arch in ["x86_64", "aarch64", "i686"] {
        let p = Project::new(arch, false);
        p.seed(false, false);
        p.archive(&["a.o", "b.o", "spare.o"]);
        p.agrees(false, 41);
        let mut bytes = std::fs::read(p.path("lib.a")).unwrap();
        // GNU archive index: BE32 count, BE32 member offsets, NUL names.
        let count = u32::from_be_bytes(bytes[68..72].try_into().unwrap()) as usize;
        let mut name = 72 + count * 4;
        let mut providers = Vec::new();
        for i in 0..count {
            let end = name + bytes[name..].iter().position(|&b| b == 0).unwrap();
            if &bytes[name..end]
                == if arch == "i686" {
                    b"_foo".as_slice()
                } else {
                    b"foo".as_slice()
                }
            {
                providers.push(72 + i * 4);
            }
            name = end + 1;
        }
        assert_eq!(providers.len(), 2);
        for i in 0..4 {
            bytes.swap(providers[0] + i, providers[1] + i);
        }
        std::fs::write(p.path("lib.a"), bytes).unwrap();
        p.agrees(false, 42);
    }
}
#[test]
fn archive_body_edits_and_unrelated_additions_still_patch() {
    for (arch, macho) in [
        ("arm64", true),
        ("x86_64", true),
        ("x86_64", false),
        ("aarch64", false),
        ("i686", false),
    ] {
        if !available(macho) {
            continue;
        }
        let p = Project::new(arch, macho);
        p.seed(false, false);
        p.object("other", &p.function("other", 0, false));
        p.archive(&["a.o", "other.o", "spare.o"]);
        assert!(p.agrees(false, 41).contains("patch-link:"));
        for value in [43, 44] {
            p.object("a", &p.function("foo", value, false));
            p.archive(&["a.o", "other.o", "spare.o"]);
            let log = p.agrees(false, value);
            assert!(log.contains("patch-link:"), "{arch}: {log}");
        }
    }
}
