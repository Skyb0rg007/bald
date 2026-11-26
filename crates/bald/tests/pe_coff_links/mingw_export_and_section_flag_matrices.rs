//! MinGW DLL exports and final section flags against lld-link and GNU ld.

use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::support::bald_as;
use crate::support::gnu_ld;
use bald_test_support_pe::pe::has;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

fn machine(arch: Arch) -> &'static str {
    match arch {
        Arch::X64 => "-machine:x64",
        Arch::I386 => "-machine:x86",
        Arch::Arm64 => "-machine:arm64",
    }
}

struct Families {
    f: Fixture,
    serial: Cell<usize>,
}

impl Families {
    fn new() -> Self {
        Families { f: Fixture::new(), serial: Cell::new(0) }
    }

    fn assemble(&self, arch: Arch, source: &str) -> PathBuf {
        let path = self.f.path("input.s");
        std::fs::write(&path, source).unwrap();
        let object = path.with_extension("o");
        let target = format!("--target={}-windows-gnu", arch.name());
        self.f.tool("clang", &[target.as_ref(), "-c".as_ref(), path.as_os_str(), "-o".as_ref(), object.as_os_str()]);
        object
    }

    fn link(&self, linker: Linker, arch: Arch, objects: &[PathBuf], flags: &[String]) -> PathBuf {
        self.serial.set(self.serial.get() + 1);
        let image = self.f.path(&format!("out-{}.dll", self.serial.get()));
        let output = self
            .f
            .command(linker)
            .env_remove("LINK")
            .env_remove("_LINK_")
            .args(["-lldmingw", "-dll", "-noentry", "-safeseh:no", machine(arch)])
            .arg(format!("-out:{}", image.display()))
            .args(flags)
            .args(objects)
            .output()
            .unwrap();
        assert!(output.status.success(), "{linker:?}: {}", String::from_utf8_lossy(&output.stderr));
        image
    }

    /// Export names in table order.
    fn exports(&self, image: &Path) -> Vec<String> {
        let dump = self.f.tool("llvm-readobj", &["--coff-exports".as_ref(), image.as_os_str()]);
        String::from_utf8_lossy(&dump.stdout)
            .lines()
            .filter_map(|line| line.strip_prefix("  Name: "))
            .map(str::to_owned)
            .collect()
    }
}

fn flags(image: &Path) -> BTreeMap<Vec<u8>, u32> {
    Image::read(image).sections.into_iter().map(|s| (s.name, s.characteristics)).collect()
}

#[test]
fn complete_exports_across_names_and_archive_identity() {
    if !available(&["llvm-readobj"]) {
        return;
    }
    let t = Families::new();
    for arch in ARCHES {
        let prefix = arch.prefix();
        let mut names: Vec<String> = [
            "user",
            "user_cdecl",
            "DllMain",
            "DllEntryPoint",
            "DllMainCRTStartup",
            "__dso_handle",
            "_fmode",
            "environ",
        ]
        .iter()
        .map(|name| format!("{prefix}{name}"))
        .collect();
        names.extend(
            ["_DllMain@12", "@user_fast@4", "_user_std@4", "__rtti_hidden", "___rtti_visible", "__imp_hidden"]
                .iter()
                .chain(&["__head_hidden", "_head_visible"])
                .map(|name| (*name).to_owned()),
        );
        let source: String = std::iter::once(".text\n".to_owned())
            .chain(names.iter().map(|n| format!(".globl \"{n}\"\n\"{n}\": ret\n")))
            .collect();
        let object = t.assemble(arch, &source);
        for (library, eager) in [
            (None, false),
            (Some("libgcc.a"), false),
            (Some("libgcc.a"), true),
            (Some("librenamed.a"), false),
            (Some("librenamed.a"), true),
        ] {
            let mut objects = vec![object.clone()];
            let mut base = Vec::new();
            if let Some(library) = library {
                let archive = t.f.path(library);
                t.f.tool("llvm-ar", &["rcs".as_ref(), archive.as_os_str(), object.as_os_str()]);
                if eager {
                    objects.clear();
                    base.push(format!("-wholearchive:{}", archive.display()));
                } else {
                    objects = vec![archive];
                    base.push(format!("-include:{prefix}user"));
                }
            }
            for policy in
                [vec![], vec![format!("-exclude-symbols:{prefix}user")], vec!["-export:forced=__dso_handle".to_owned()]]
            {
                let all: Vec<String> = base.iter().chain(&policy).cloned().collect();
                let context = format!("{arch:?} {library:?} eager={eager} {policy:?}");
                let reference = t.exports(&t.link(Linker::Lld, arch, &objects, &all));
                let candidate = t.exports(&t.link(Linker::Bald, arch, &objects, &all));
                assert_eq!(candidate, reference, "{context}");
                if library != Some("libgcc.a") && policy.is_empty() {
                    assert!(candidate.iter().any(|n| n == "user"), "{context}: {candidate:?}");
                }
                if policy.first().is_some_and(|p| p.starts_with("-export:")) {
                    assert!(candidate.iter().any(|n| n == "forced"), "{context}: {candidate:?}");
                }
            }
        }
    }
}

const RESERVED_FLAGS: u32 = 0x01f0_1f0f;

#[test]
fn image_flags_after_grouping_and_merging() {
    if !available(&[]) {
        return;
    }
    let t = Families::new();
    for arch in ARCHES {
        let object = t.assemble(
            arch,
            ".text\n.globl entry\nentry: ret\n.section .custom,\"dr\"\n.p2align 4\n.long 7\n\
             .section .more,\"dw\"\n.long 9\n.section .comdat,\"dr\",discard,key\n.globl key\nkey:.long 23\n\
             .section .discard,\"drn\"\n.long 99\n.section .drectve,\"yn\"\n",
        );
        let mut data = std::fs::read(&object).unwrap();
        let count = usize::from(u16::from_le_bytes([data[2], data[3]]));
        // Valid alignment and TYPE_NO_PAD bookkeeping; test final image
        // permissions independently from object alignment interpretation.
        for at in (20..20 + 40 * count).step_by(40) {
            data[at + 36] |= 8;
        }
        std::fs::write(&object, data).unwrap();
        for merge in [vec![], vec!["-merge:.custom=.text".to_owned()], vec!["-merge:.custom=.more".to_owned()]] {
            let reference = flags(&t.link(Linker::Lld, arch, std::slice::from_ref(&object), &merge));
            let candidate = flags(&t.link(Linker::Bald, arch, std::slice::from_ref(&object), &merge));
            for (name, value) in &reference {
                assert_eq!(candidate.get(name), Some(value), "{arch:?} {merge:?} {}", String::from_utf8_lossy(name));
            }
            assert!(!candidate.contains_key(&b".discard"[..]), "{arch:?} {merge:?}");
            assert!(!candidate.contains_key(&b".drectve"[..]), "{arch:?} {merge:?}");
            for value in candidate.values() {
                assert_eq!(value & RESERVED_FLAGS, 0, "{arch:?} {merge:?} {value:#x}");
                assert_ne!(value & 0x4000_0000, 0, "{arch:?} {merge:?} {value:#x}");
            }
        }
    }
}

#[test]
fn gnu_user_exclusions_keep_stdcall_and_fastcall_identity() {
    let reference = gnu_ld();
    if !available(&["llvm-readobj"]) {
        return;
    }
    if !has(&reference.to_string_lossy()) {
        eprintln!("skipping: {} missing", reference.display());
        return;
    }
    let t = Families::new();
    let bald = bald_as(&t.f.t, "x86_64-w64-mingw32-ld");
    for arch in [Arch::X64, Arch::I386] {
        let prefix = arch.prefix();
        let source: String = [format!("{prefix}user"), "_user_std@4".to_owned(), "@user_fast@4".to_owned()]
            .iter()
            .fold(".text\n".to_owned(), |text, n| text + &format!(".globl \"{n}\"\n\"{n}\":ret\n"));
        let object = t.assemble(arch, &source);
        for exclusion in ["user", "_user", "user_std@4", "_user_std@4", "@user_fast@4"] {
            let exports = [(&reference, "gnu-reference.dll"), (&bald, "gnu-candidate.dll")].map(|(linker, name)| {
                let image = t.f.path(name);
                let output = Command::new(linker)
                    .current_dir(t.f.path(""))
                    .env("BALD_CACHE", "0")
                    .args(["-m", if arch == Arch::I386 { "i386pe" } else { "i386pep" }, "-shared", "-e"])
                    .arg(format!("{prefix}user"))
                    .arg(format!("--exclude-symbols={exclusion}"))
                    .arg(&object)
                    .arg("-o")
                    .arg(&image)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{}: {}", linker.display(), String::from_utf8_lossy(&output.stderr));
                t.exports(&image)
            });
            assert_eq!(exports[1], exports[0], "{arch:?} {exclusion}");
        }
    }
}

#[test]
fn extended_relocation_bookkeeping_is_not_an_image_flag() {
    if !available(&[]) {
        return;
    }
    let t = Families::new();
    for arch in ARCHES {
        let object = t.assemble(
            arch,
            &format!(
                ".text\n.globl entry\nentry:ret\n.section .custom,\"dr\"\n.rept 65536\n{} entry\n.endr\n",
                arch.word()
            ),
        );
        for linker in LINKERS {
            for merge in [vec![], vec!["-merge:.custom=.text".to_owned()]] {
                for value in flags(&t.link(linker, arch, std::slice::from_ref(&object), &merge)).values() {
                    assert_eq!(value & RESERVED_FLAGS, 0, "{arch:?} {linker:?} {merge:?} {value:#x}");
                }
            }
        }
    }
}
