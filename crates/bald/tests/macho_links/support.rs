//! Helpers shared by this binary's modules.
// Most of this binary's modules run only on Linux; elsewhere their
// helpers here go unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_base::bald_executable;
use bald_test_support_base::fs::make_file_link;
use bald_test_support_macho::image::{MachoSection, c_str};
use bald_test_support_macho::lld_pairs::{Image, LldPairs};
use bald_test_support_macho::macho::Md;
use bald_test_support_macho::macho::assert_success;
use bald_test_support_macho::macho::llvm_tool;
use bald_test_support_macho::tbd::{Tbd, stub_sdk};
use std::cell::Cell;
use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub(crate) fn run_linker(program: &Path, bald: bool, args: &[&str], out: &Path, inputs: &[&Path]) -> Output {
    let mut command = Command::new(program);
    if bald {
        command.env("BALD_CACHE", "0");
    }
    command.args(args).arg("-o").arg(out).args(inputs).output().unwrap()
}

/// Assemble `source` for `triple` with llvm-mc.
pub(crate) fn assemble(t: &Md, triple: &str, name: &str, source: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    let out = Command::new("llvm-mc")
        .args([&format!("-triple={triple}"), "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&path)
        .output()
        .unwrap();
    assert_success(&out, "llvm-mc");
    object
}

/// The dyld-info binding lines (`llvm-objdump --bind` for classic opcodes,
/// `--dyld-info` for chained fixups) that name `symbol` in `image`.
pub(crate) fn binds_of(image: &Path, symbol: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for flags in [&["--macho", "--bind"][..], &["--macho", "--dyld-info"][..]] {
        let out = llvm_tool("llvm-objdump").args(flags).arg(image).output().unwrap();
        if !out.status.success() {
            continue;
        }
        lines.extend(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| l.split_whitespace().any(|w| w == symbol))
                .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")),
        );
    }
    lines
}

pub(crate) fn link(t: &Md, out: &str, arch: &str, inputs: &[&Path], extra: &[&str]) -> (PathBuf, Output) {
    let sdk = write_system_stub(t);
    let path = t.path(out);
    let output = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "13", "13", "-o"])
        .arg(&path)
        .args(inputs)
        .args(extra)
        .arg("-lSystem")
        .arg("-L")
        .arg(&sdk)
        .output()
        .unwrap();
    (path, output)
}

pub(crate) fn target(arch: &str) -> String {
    format!("{arch}-apple-macos13")
}

/// A libSystem stub exporting the few C library names these tests import.
pub(crate) fn write_system_stub(t: &Md) -> PathBuf {
    Tbd::new("/usr/lib/libSystem.B.dylib", "_puts, ___cxa_atexit, dyld_stub_binder")
        .version("1319")
        .write(t.path("sdk/libSystem.tbd"));
    t.path("sdk")
}

/// A libSystem stub with what the inputs here import.
pub(crate) fn system_tbd(t: &Md) -> PathBuf {
    Tbd::new("/usr/lib/libSystem.B.dylib", "dyld_stub_binder, _printf").write(t.path("libSystem.tbd"))
}

/// A stand-in SDK: libSystem and a libobjc stub.
pub(crate) fn objc_sdk(t: &Md) -> PathBuf {
    stub_sdk(
        t.path("sdk"),
        &[
            ("libSystem.tbd", Tbd::new("/usr/lib/libSystem.B.dylib", "_printf, _puts, dyld_stub_binder").version("1")),
            ("libobjc.tbd", Tbd::new("/usr/lib/libobjc.A.dylib", "_objc_msgSend, __objc_empty_cache").version("1")),
        ],
    )
}

/// A stand-in SDK root with libSystem and the text stubs in `stubs`
/// (`(library name, exported symbols)`), installed as `/usr/lib/lib<name>`.
pub(crate) fn sdk_with_stubs(t: &Md, stubs: &[(&str, &str)]) -> PathBuf {
    let root = t.path("sdk");
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    let system = [("System", "dyld_stub_binder, __tlv_bootstrap")];
    for (name, symbols) in system.iter().chain(stubs) {
        let install = if *name == "System" {
            "/usr/lib/libSystem.B.dylib".to_owned()
        } else {
            format!("/usr/lib/lib{name}.dylib")
        };
        Tbd::new(&install, symbols).version("1").write(root.join(format!("usr/lib/lib{name}.tbd")));
    }
    root
}

/// Run `linker` as ld64 for `arch` against `root`, writing `out`.
pub(crate) fn ld64(linker: &Path, arch: &str, root: &Path, out: &Path, args: &[&std::ffi::OsStr]) -> Output {
    Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
        .arg(root)
        .arg("-o")
        .arg(out)
        .args(args)
        .output()
        .unwrap()
}

/// Whether clang and the LLVM tools for Mach-O are here; says so when not.
pub(crate) fn macho_tools() -> bool {
    let ok = bald_test_support_macho::macho::have_tools();
    if !ok {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
    }
    ok
}

pub(crate) fn macos11_pairs() -> LldPairs {
    let t = LldPairs::new();
    t.set_version("11");
    t
}

pub(crate) fn llvm_archive(path: &Path, members: &[&Path]) -> PathBuf {
    let out = llvm_tool("llvm-ar").arg("rcs").arg(path).args(members).output().unwrap();
    assert_success(&out, "llvm-ar");
    path.to_owned()
}

/// Links from one scratch directory, the linkers' working directory, by
/// bald (as an `ld64.lld` link) and the reference ld64.lld, as `-arch <arch>
/// -platform_version <platform> -no_uuid -L. -lSystem <inputs> <flags>`
/// against a libSystem stub for macOS and Mac Catalyst.
pub(crate) struct Ld64Pairs {
    pub(crate) md: Md,
    serial: Cell<u32>,
}

pub(crate) const MACOS13: [&str; 3] = ["macos", "13", "13"];

impl Ld64Pairs {
    pub(crate) fn new() -> Self {
        let t = Ld64Pairs { md: Md::new(), serial: Cell::new(0) };
        make_file_link(bald_executable(), t.path("ld64.lld")).unwrap();
        t.system(
            "[ arm64-macos, x86_64-macos, arm64-maccatalyst, x86_64-maccatalyst ]",
            "dyld_stub_binder, __tlv_bootstrap",
        );
        t
    }

    fn next(&self) -> u32 {
        self.serial.set(self.serial.get() + 1);
        self.serial.get()
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.md.path(name)
    }

    /// Write the libSystem stub for `targets` (a bracketed list) exporting `symbols`.
    pub(crate) fn system(&self, targets: &str, symbols: &str) {
        Tbd::new("/usr/lib/libSystem.B.dylib", symbols).targets(targets).write(self.path("libSystem.tbd"));
    }

    pub(crate) fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// Compile `source` (extension `suffix`) for `target` with `flags`.
    pub(crate) fn compile(&self, target: &str, source: &str, flags: &[&str], suffix: &str) -> PathBuf {
        let name = format!("input{}.{suffix}", self.next());
        self.md.compile(&["clang", "-target", target], &name, source, flags)
    }

    /// Compile C for `<arch>-apple-macos13` at -O1, with `extra` flags.
    pub(crate) fn c(&self, arch: &str, source: &str, extra: &[&str]) -> PathBuf {
        self.compile(&format!("{arch}-apple-macos13"), source, &[&["-O1"], extra].concat(), "c")
    }

    /// Assemble `source` for arm64-apple-macos13.
    pub(crate) fn asm(&self, source: &str) -> PathBuf {
        self.compile("arm64-apple-macos13", source, &[], "s")
    }

    /// Run ld64.lld (`reference`) or bald with `args`, requiring `success`
    /// and no panic; its stderr.
    pub(crate) fn run(&self, reference: bool, args: &[&OsStr], success: bool) -> String {
        let linker = if reference { bald_test_support_macho::macho::ld64() } else { self.path("ld64.lld") };
        let out = Command::new(&linker)
            .current_dir(self.md.dir.path())
            .env("BALD_CACHE", "0")
            .env("BALD_THREADS", "1")
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.success(), success, "{} {args:?}:\n{stderr}", linker.display());
        assert!(!stderr.contains("panicked at"), "{args:?}:\n{stderr}");
        stderr
    }

    /// Link for `arch` and `platform`, requiring `success`; the output path.
    pub(crate) fn link_as(
        &self,
        reference: bool,
        arch: &str,
        platform: [&str; 3],
        inputs: &[&Path],
        flags: &[&str],
        success: bool,
    ) -> PathBuf {
        let out = self.path(&format!("output{}", self.next()));
        let mut args: Vec<&OsStr> = ["-arch", arch, "-platform_version"].map(OsStr::new).to_vec();
        args.extend(platform.map(OsStr::new));
        args.extend(["-no_uuid", "-L.", "-lSystem"].map(OsStr::new));
        args.extend(inputs.iter().map(|p| p.as_os_str()));
        args.extend(flags.iter().map(OsStr::new));
        args.extend([OsStr::new("-o"), out.as_os_str()]);
        self.run(reference, &args, success);
        out
    }

    /// An arm64 macOS 13 link that must succeed.
    pub(crate) fn link(&self, reference: bool, inputs: &[&Path], flags: &[&str]) -> Image {
        Image::read(&self.link_as(reference, "arm64", MACOS13, inputs, flags, true))
    }

    /// An arm64 macOS 13 link that must fail.
    pub(crate) fn fails(&self, reference: bool, inputs: &[&Path], flags: &[&str]) {
        self.link_as(reference, "arm64", MACOS13, inputs, flags, false);
    }
}

/// The section whose header names `segment,name`.
pub(crate) fn header_section(image: &Image, segment: &str, name: &str) -> Option<MachoSection> {
    image.sections().into_iter().find(|s| s.segment == segment && s.name == name)
}

/// The bytes of section `segment,name`; none for a zerofill section.
pub(crate) fn section_bytes(image: &Image, segment: &str, name: &str) -> Vec<u8> {
    let s = header_section(image, segment, name).unwrap_or_else(|| panic!("no {segment},{name}"));
    if s.flags & 0xff == 1 {
        return Vec::new();
    }
    image.data[s.file_offset as usize..][..s.size as usize].to_vec()
}

/// The string a load command (a dylib or install-name one) points at.
pub(crate) fn command_string(command: &[u8]) -> String {
    c_str(command, Le::get_at::<u32>(command, 8) as usize)
}

/// The names of the function and static stabs.
pub(crate) fn debug_map_names(image: &Image) -> Vec<String> {
    image.stabs().into_iter().filter(|s| [0x24, 0x26].contains(&s.n_type)).map(|s| s.name).collect()
}
