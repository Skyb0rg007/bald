//! Mach-O links from one scratch directory, the linkers' working directory,
//! by the reference ld64.lld and by bald run as `ld64.lld`: plain, or
//! retained (`--stats --incremental` in this directory's cache, writing
//! `out`) beside a fresh uncached `--incremental` link to `fresh/out`.

use bald_test_support_base::bald_executable;
use bald_test_support_base::fs::make_file_link;
use bald_test_support_macho::lld_pairs::Image;
use bald_test_support_macho::macho::{Md, ld64};
use std::cell::Cell;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB` and
/// `LC_LOAD_UPWARD_DYLIB`.
const DEPENDENCY_COMMANDS: [u32; 4] = [0xc, 0x8000_0018, 0x8000_001f, 0x8000_0023];

pub(crate) const ARCHES: [&str; 2] = ["arm64", "x86_64"];

/// A list of arguments, some of them paths.
pub(crate) fn args<I: IntoIterator<Item = S>, S: AsRef<OsStr>>(items: I) -> Vec<OsString> {
    items.into_iter().map(|item| item.as_ref().to_owned()).collect()
}

/// The image's sorted `(install name, current, compatibility)` dependencies.
pub(crate) fn dependencies(image: &Path) -> Vec<(Vec<u8>, u32, u32)> {
    let image = Image::read(image);
    let word = |data: &[u8], at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let mut rows: Vec<_> = DEPENDENCY_COMMANDS
        .iter()
        .flat_map(|&cmd| image.commands(cmd))
        .map(|data| {
            let name = &data[word(data, 8) as usize..];
            let name = name.split(|&b| b == 0).next().unwrap().to_vec();
            (name, word(data, 16), word(data, 20))
        })
        .collect();
    rows.sort();
    rows
}

pub(crate) struct RetainedLinks {
    pub(crate) md: Md,
    serial: Cell<u32>,
}

impl RetainedLinks {
    pub(crate) fn new() -> Self {
        let t = RetainedLinks { md: Md::new(), serial: Cell::new(0) };
        make_file_link(bald_executable(), t.path("ld64.lld")).unwrap();
        std::fs::create_dir(t.path("fresh")).unwrap();
        t
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.md.path(name)
    }

    pub(crate) fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// Assemble `source` for `<arch>-apple-macos11`.
    pub(crate) fn asm(&self, arch: &str, source: &str) -> PathBuf {
        self.serial.set(self.serial.get() + 1);
        let target = format!("{arch}-apple-macos11");
        self.md.compile(&["clang", "-target", &target], &format!("input{}.s", self.serial.get()), source, &[])
    }

    fn run(
        &self,
        linker: &Path,
        process: &[&str],
        inputs: &[&Path],
        flags: &[OsString],
        out: &Path,
        cache: bool,
    ) -> Output {
        let store = if cache { self.path("cache").into_os_string() } else { "0".into() };
        Command::new(linker)
            .current_dir(self.md.dir.path())
            .env("BALD_CACHE", store)
            .args(process)
            .args(flags)
            .args(inputs)
            .arg("-o")
            .arg(out)
            .output()
            .unwrap()
    }

    /// The reference ld64.lld's (`reference`) or bald's plain uncached link
    /// to `output`, and its path.
    pub(crate) fn link<S: AsRef<OsStr>>(
        &self,
        reference: bool,
        inputs: &[&Path],
        flags: &[S],
        output: &str,
    ) -> (Output, PathBuf) {
        let out = self.path(output);
        let (linker, process) =
            if reference { (ld64(), &[][..]) } else { (self.path("ld64.lld"), &["--no-fork", "--threads=1"][..]) };
        (self.run(&linker, process, inputs, &args(flags), &out, false), out)
    }

    /// The reference link to `reference`, which must succeed or fail as
    /// `success`; its path and stderr.
    pub(crate) fn reference<S: AsRef<OsStr>>(&self, inputs: &[&Path], flags: &[S], success: bool) -> (PathBuf, String) {
        let (output, path) = self.link(true, inputs, flags, "reference");
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.success(), success, "ld64.lld {:?}:\n{stderr}", args(flags));
        (path, stderr)
    }

    /// Link `inputs` and `provider.tbd` holding `text` by the reference and
    /// by bald retained and fresh, all succeeding as `success`, with the same
    /// dependencies when they do; the reference's failure names `reason`.
    /// bald's stderr.
    pub(crate) fn check_stub<S: AsRef<OsStr>>(
        &self,
        text: &str,
        inputs: &[&Path],
        flags: &[S],
        success: bool,
        reason: Option<&str>,
    ) -> String {
        let stub = self.write("provider.tbd", text);
        let inputs = [inputs, &[stub.as_path()]].concat();
        let (reference, stderr) = self.reference(&inputs, flags, success);
        if let (false, Some(reason)) = (success, reason) {
            assert!(stderr.contains(reason), "{stderr}");
        }
        let (image, log) = self.compare(&inputs, flags, success);
        if success {
            assert_eq!(dependencies(&image), dependencies(&reference), "{text}");
        }
        log
    }

    /// bald's retained and fresh links, which must both succeed or fail as
    /// `success`: on success with the same bytes, on failure leaving any
    /// earlier `out` as it was. The retained image and its stderr.
    pub(crate) fn compare<S: AsRef<OsStr>>(&self, inputs: &[&Path], flags: &[S], success: bool) -> (PathBuf, String) {
        let out = self.path("out");
        let old = std::fs::read(&out).ok();
        let flags = args(flags);
        let linker = self.path("ld64.lld");
        let retained =
            self.run(&linker, &["--no-fork", "--threads=1", "--stats", "--incremental"], inputs, &flags, &out, true);
        let cold = self.path("fresh/out");
        let fresh = self.run(&linker, &["--no-fork", "--threads=1", "--incremental"], inputs, &flags, &cold, false);
        let stderr = String::from_utf8_lossy(&retained.stderr).into_owned();
        assert_eq!(retained.status.success(), success, "retained {flags:?}:\n{stderr}");
        assert_eq!(fresh.status.success(), success, "fresh {flags:?}:\n{}", String::from_utf8_lossy(&fresh.stderr));
        if success {
            assert!(std::fs::read(&out).unwrap() == std::fs::read(&cold).unwrap(), "retained != fresh {flags:?}");
        } else if let (Some(old), Ok(now)) = (old, std::fs::read(&out)) {
            assert!(old == now, "a failed link changed the previous output {flags:?}");
        }
        (out, stderr)
    }
}
