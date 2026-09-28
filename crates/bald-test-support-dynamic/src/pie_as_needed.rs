use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use crate::elf_libc::{bald_as_ld, glibc_static_available};
use crate::elf_tools::readelf_stdout;

pub struct AsNeeded {
    pub t: TestDir,
    pub bdir: PathBuf,
}

impl AsNeeded {
    pub fn new() -> Option<Self> {
        if !elf_x86_64_host() {
            eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
            return None;
        }
        if !glibc_static_available() {
            eprintln!("skipping: glibc not installed");
            return None;
        }
        let t = TestDir::new();
        let bdir = bald_as_ld(&t);
        Some(Self { t, bdir })
    }

    /// `gcc` linking with bald.
    pub fn gcc(&self) -> Command {
        let mut command = Command::new("gcc");
        command.arg(format!("-B{}", self.bdir.display()));
        command
    }

    pub fn build_dso(&self, name: &str, source: &str, dependencies: &[&Path]) -> PathBuf {
        let src = self.t.path(&format!("{name}.c"));
        let output = self.t.path(&format!("lib{name}.so"));
        std::fs::write(&src, source).unwrap();
        output_ok(
            Command::new("gcc")
                .args(["-shared", "-fpic", "-Wl,-soname"])
                .arg(format!("lib{name}.so"))
                .arg("-o")
                .arg(&output)
                .arg(&src)
                .arg("-Wl,--no-as-needed")
                .args(dependencies)
                .arg("-Wl,-rpath,$ORIGIN"),
            &format!("building lib{name}.so"),
        );
        output
    }

    pub fn base_dsos(&self) -> (PathBuf, PathBuf, PathBuf) {
        let provider = self.build_dso("provider", "int leaf(void){ return 40; }\n", &[]);
        let requester = self.build_dso(
            "requester",
            "extern int leaf(void); int request(void){ return leaf()+1; }\n",
            &[],
        );
        let carrier = self.build_dso(
            "carrier",
            "extern int leaf(void); int carry(void){ return leaf()+2; }\n",
            &[&provider],
        );
        assert!(self.dynamic(&carrier).contains("libprovider.so"));
        (provider, requester, carrier)
    }

    /// `libbridge.so` (needing `provider`) and `libdeep-carrier.so` (needing
    /// the bridge): a dependency two levels below the executable.
    pub fn deep_carrier(&self, provider: &Path) -> (PathBuf, PathBuf) {
        let bridge = self.build_dso("bridge", "int bridge(void){ return 3; }\n", &[provider]);
        let deep_carrier = self.build_dso(
            "deep-carrier",
            "int deep_carry(void){ return 2; }\n",
            &[&bridge],
        );
        (bridge, deep_carrier)
    }

    pub fn link(&self, name: &str, source: &str, inputs: &[(&str, &Path)]) -> PathBuf {
        let main = self.t.path(&format!("{name}.c"));
        let output = self.t.path(&format!("{name}.out"));
        std::fs::write(&main, source).unwrap();
        let mut command = self.gcc();
        command.arg("-o").arg(&output).arg(&main);
        for &(flag, input) in inputs {
            command.arg(format!("-Wl,{flag}")).arg(input);
        }
        output_ok(
            command.arg("-Wl,-rpath,$ORIGIN"),
            &format!("linking {name}"),
        );
        output
    }

    pub fn compile(&self, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let src = self.t.path(name);
        let object = src.with_extension("o");
        std::fs::write(&src, source).unwrap();
        output_ok(
            Command::new("gcc")
                .arg("-c")
                .args(flags)
                .arg("-o")
                .arg(&object)
                .arg(&src),
            &format!("building {name}"),
        );
        object
    }

    pub fn dynamic(&self, image: &Path) -> String {
        readelf_stdout(&["-dW", "--dyn-syms"], image)
    }

    pub fn naked_reference(&self) -> PathBuf {
        self.compile(
            "naked-reference.s",
            ".globl leaf\n.type leaf,@object\n.section .note.GNU-stack,\"\",@progbits\n",
            &[],
        )
    }

    pub fn assert_runs(&self, image: &Path) {
        assert_eq!(run(image).status.code(), Some(0));
    }

    /// Link `main` then `tail` under each `--unresolved-symbols` mode: an
    /// undefined reference from a DSO links only when DSO references are
    /// ignored.
    pub fn assert_dso_unresolved_policy(&self, name: &str, main: &Path, tail: &[&OsStr]) {
        for (suffix, mode, links) in [
            ("default", None, false),
            ("ignore-all", Some("ignore-all"), true),
            ("ignore-object", Some("ignore-in-object-files"), false),
            ("ignore-dso", Some("ignore-in-shared-libs"), true),
            ("report-all", Some("report-all"), false),
        ] {
            let mut command = self.gcc();
            command
                .arg("-o")
                .arg(self.t.path(&format!("{name}-{suffix}.out")))
                .arg(main);
            if let Some(mode) = mode {
                command.arg(format!("-Wl,--unresolved-symbols={mode}"));
            }
            let linked = command.args(tail).output().unwrap().status.success();
            assert_eq!(linked, links, "{name}: {suffix}");
        }
    }
}

/// The `readelf` row ending in ` name`.
pub fn dynamic_row<'a>(dynamic: &'a str, name: &str) -> Option<&'a str> {
    let suffix = format!(" {name}");
    dynamic.lines().find(|line| line.ends_with(&suffix))
}
