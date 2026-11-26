//! Assembled x86-64 ELF inputs linked by bald and its reference linkers in
//! one scratch directory.

use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::output_ok;
use bald_test_support_base::elf_tools::readelf_stdout;
use std::fmt::Debug;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A scratch directory holding `entry.o`, which defines `_start` and a
/// `.data` symbol `datum`. Links write `out` there.
pub struct AsmLinks {
    dir: tempfile::TempDir,
}

impl Default for AsmLinks {
    fn default() -> Self {
        Self::new()
    }
}

impl AsmLinks {
    pub fn new() -> Self {
        let links = Self { dir: tempfile::tempdir().unwrap() };
        links.obj(
            "entry",
            ".text\n.globl _start\n_start: ret\n.data\n.globl datum\ndatum: .quad 1\n.section .note.GNU-stack,\"\",@progbits\n",
        );
        links
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// bald under the personality `name` selects (`bald`, `ld.lld`).
    pub fn bald(&self, name: &str) -> PathBuf {
        bald_as(self.dir.path(), name)
    }

    pub fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }

    /// Assemble `source` into `<name>.o` with clang, returning that name.
    pub fn obj(&self, name: &str, source: &str) -> String {
        self.write(&format!("{name}.s"), source);
        let object = format!("{name}.o");
        output_ok(
            Command::new("clang").current_dir(self.dir.path()).args([
                "--target=x86_64-linux-gnu",
                "-c",
                &format!("{name}.s"),
                "-o",
                &object,
            ]),
            "clang",
        );
        object
    }

    pub fn archive(&self, name: &str, objects: &[&str]) -> String {
        let archive = format!("{name}.a");
        output_ok(Command::new("ar").current_dir(self.dir.path()).args(["rcs", &archive]).args(objects), "ar");
        archive
    }

    /// Assemble `source` and link it with GNU ld `gnu` into `<name>.so`
    /// (soname `<name>.so`).
    pub fn dso(&self, gnu: &Path, name: &str, source: &str) -> String {
        let object = self.obj(name, source);
        let library = format!("{name}.so");
        output_ok(
            Command::new(gnu)
                .current_dir(self.dir.path())
                .args(["-shared", "-o", &library, "-soname", &library, &object]),
            "ld -shared",
        );
        library
    }

    /// `linker -o out <args>`, run in the directory; bald runs with `--no-fork`.
    pub fn link(&self, linker: &Path, args: &[&str]) -> Output {
        let mut command = Command::new(linker);
        if linker.starts_with(self.dir.path()) {
            command.arg("--no-fork");
        }
        command.current_dir(self.dir.path()).env("BALD_CACHE", "0").args(["-o", "out"]).args(args);
        command.output().unwrap_or_else(|error| panic!("cannot run {}: {error}", linker.display()))
    }

    pub fn link_ok(&self, linker: &Path, args: &[&str]) {
        let output = self.link(linker, args);
        assert!(output.status.success(), "{} {args:?}:\n{}", linker.display(), String::from_utf8_lossy(&output.stderr));
    }

    /// The link fails, naming `symbol`.
    pub fn link_fails(&self, linker: &Path, args: &[&str], symbol: &str) {
        let output = self.link(linker, args);
        assert!(!output.status.success(), "{} {args:?} succeeded", linker.display());
        assert!(String::from_utf8_lossy(&output.stderr).contains(symbol), "{}", linker.display());
    }

    /// Link `args` with each of `linkers` and require the same `observe` of
    /// each output.
    pub fn agree<T: PartialEq + Debug>(&self, linkers: &[PathBuf], args: &[&str], observe: impl Fn(&Self) -> T) {
        let observed: Vec<T> = linkers
            .iter()
            .map(|linker| {
                self.link_ok(linker, args);
                observe(self)
            })
            .collect();
        assert!(observed.windows(2).all(|pair| pair[0] == pair[1]), "{linkers:?} {args:?}: {observed:?}");
    }

    pub fn readelf(&self, flags: &str) -> String {
        readelf_stdout(&[flags], &self.path("out"))
    }

    /// The last `readelf -sW` row of `out` naming `name`, split into fields.
    pub fn symbol(&self, name: &str) -> Vec<String> {
        let row = self
            .readelf("-sW")
            .lines()
            .rfind(|line| line.split_whitespace().last() == Some(name))
            .map(|line| line.split_whitespace().map(str::to_owned).collect::<Vec<_>>());
        row.unwrap_or_else(|| panic!("no symbol {name}"))
    }

    pub fn symbol_value(&self, name: &str) -> u64 {
        u64::from_str_radix(&self.symbol(name)[1], 16).unwrap()
    }

    pub fn symbol_size(&self, name: &str) -> u64 {
        self.symbol(name)[2].parse().unwrap()
    }

    /// Whether `out`'s `readelf -sW` has a name starting `name`.
    pub fn has_symbol(&self, name: &str) -> bool {
        self.readelf("-sW").contains(&format!(" {name}"))
    }

    /// Whether `out`'s dynamic section names `library`.
    pub fn needs(&self, library: &str) -> bool {
        self.readelf("-dW").contains(library)
    }
}
