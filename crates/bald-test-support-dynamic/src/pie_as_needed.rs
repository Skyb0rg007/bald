use std::path::{Path, PathBuf};
use std::process::Command;

use crate::elf_core::{TestDir, elf_x86_64_host, run};
use crate::elf_libc::{bald_as_ld, glibc_static_available};
use crate::elf_tools::readelf;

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

    pub fn build_dso(&self, name: &str, source: &str, dependencies: &[&Path]) -> PathBuf {
        let src = self.t.path(&format!("{name}.c"));
        let output = self.t.path(&format!("lib{name}.so"));
        std::fs::write(&src, source).unwrap();
        let result = Command::new("gcc")
            .args(["-shared", "-fpic", "-Wl,-soname"])
            .arg(format!("lib{name}.so"))
            .arg("-o")
            .arg(&output)
            .arg(&src)
            .arg("-Wl,--no-as-needed")
            .args(dependencies)
            .arg("-Wl,-rpath,$ORIGIN")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "building lib{name}.so failed:\n{}",
            String::from_utf8_lossy(&result.stderr)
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

    pub fn link(&self, name: &str, source: &str, inputs: &[(&str, &Path)]) -> PathBuf {
        let main = self.t.path(&format!("{name}.c"));
        let output = self.t.path(&format!("{name}.out"));
        std::fs::write(&main, source).unwrap();
        let mut command = Command::new("gcc");
        command
            .arg(format!("-B{}", self.bdir.display()))
            .arg("-o")
            .arg(&output)
            .arg(&main);
        for &(flag, input) in inputs {
            command.arg(format!("-Wl,{flag}")).arg(input);
        }
        let result = command.arg("-Wl,-rpath,$ORIGIN").output().unwrap();
        assert!(
            result.status.success(),
            "linking {name} failed:\n{}",
            String::from_utf8_lossy(&result.stderr)
        );
        output
    }

    pub fn compile(&self, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let src = self.t.path(name);
        let object = src.with_extension("o");
        std::fs::write(&src, source).unwrap();
        let result = Command::new("gcc")
            .arg("-c")
            .args(flags)
            .arg("-o")
            .arg(&object)
            .arg(&src)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "building {name} failed:\n{}",
            String::from_utf8_lossy(&result.stderr)
        );
        object
    }

    pub fn dynamic(&self, image: &Path) -> String {
        let output = Command::new(readelf())
            .args(["-dW", "--dyn-syms"])
            .arg(image)
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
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
}
