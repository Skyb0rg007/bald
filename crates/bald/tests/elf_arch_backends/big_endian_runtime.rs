#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn tool(&self, tool: &str, args: &[&str]) -> Output {
        let out = Command::new(tool).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{tool} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        out
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.s")), source).unwrap();
        let obj = format!("{name}.o");
        self.tool("llvm-mc", &["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj]);
        obj
    }

    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn link(&self, flavor: &str, args: &[&str]) {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

/// LLD 23.1.1 `-r` keeps every input section name as its own
/// output section (`.rodata.f0.str1.1`, `.rodata.f1.str1.1`, ...), as
/// GNU ld 2.44 does; both link these objects, and so does bald's GNU mode.
/// GCC's `-fdata-sections` puts each function's string literals in such a
/// per-function `SHF_MERGE|SHF_STRINGS` section, so a `-r` (partial) link
/// of any `-fdata-sections` code base with 256 or more of them and two
/// identical ones (here a 12,000-function ppc64 program, then x86-64)
/// reaches this.
#[test]
fn a34_berun_01_lld_relocatable_identical_merge_strings_in_distinct_sections() {
    let case = Case::new();
    let mut src = String::from(".text\n.globl _start\n_start:\n");
    for i in 0..300 {
        // write(1, sN, 5) for every string
        src.push_str(&format!("mov $1,%eax\nmov $1,%edi\nlea s{i}(%rip),%rsi\nmov $5,%edx\nsyscall\n"));
    }
    src.push_str("mov $60,%eax\nxor %edi,%edi\nsyscall\n");
    for i in 0..300 {
        src.push_str(&format!(".section .rodata.f{i}.str1.1,\"aMS\",@progbits,1\ns{i}: .asciz \"same\\n\"\n"));
    }
    let obj = case.asm("x86_64-linux-gnu", "strings", &src);
    case.link("ld.lld", &["-r", "-o", "partial.o", &obj]);
    // Equal bytes in different output sections are not aliases. A release
    // build used to leave all but the first section empty; a later link of
    // identical strings can conceal that corruption.
    let partial = std::fs::read(case.path("partial.o")).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&partial).unwrap();
    for i in 0..300 {
        let name = format!(".rodata.f{i}.str1.1");
        let section = view.sections().find(|section| view.section_name_eq(*section, name.as_bytes())).unwrap();
        assert_eq!(&partial[section.file_range(partial.len()).unwrap()], b"same\n\0", "{name}");
    }
    case.link("ld.lld", &["-o", "prog", "partial.o"]);
    let out = Command::new(case.path("prog")).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "same\n".repeat(300));
}
