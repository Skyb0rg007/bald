#![cfg(target_os = "linux")]
//! ld.lld 23 dynamic metadata details bald's lld personality follows:
//! IRELATIVE records stay in `.rela.dyn` beside a PLT, `.symtab` names a
//! versioned import without its version, and a `--defsym` does not drop an
//! unrelated undefined weak import from a non-PIE `.dynsym`. A static
//! executable's `.got` is writable and covered by PT_GNU_RELRO, as in both
//! GNU ld and lld.

use bald_test_support_base::bald_bfd_executable;
use std::path::PathBuf;
use std::process::Command;

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("bald-lldmeta-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn assemble(&self, name: &str, source: &str) {
        std::fs::write(self.0.join(format!("{name}.s")), source).unwrap();
        let status = Command::new("as")
            .current_dir(&self.0)
            .args([&format!("{name}.s"), "-o", &format!("{name}.o")])
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn link(&self, personality: &str, args: &[&str]) {
        let out = Command::new(bald_bfd_executable())
            .current_dir(&self.0)
            .env("BALD_CACHE", "0")
            .args(["-flavor", bald_test_support_drivers::elf_flavor(personality)])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn readelf(&self, args: &[&str]) -> String {
        let out = Command::new("readelf").current_dir(&self.0).args(args).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const STACK: &str = ".section .note.GNU-stack,\"\",@progbits\n";

#[test]
fn lld_irelative_stays_in_rela_dyn_beside_a_plt() {
    let d = Dir::new("irel");
    d.assemble("lib", &format!(".globl g\ng: ret\n{STACK}"));
    d.assemble(
        "m",
        &format!(
            ".globl _start\n.type ifn,@gnu_indirect_function\nifn: lea impl(%rip), %rax\nret\n\
             impl: ret\n_start: call g@PLT\ncall ifn\nret\n{STACK}"
        ),
    );
    d.link("lld", &["-shared", "lib.o", "-o", "libg.so"]);
    d.link("lld", &["-pie", "m.o", "libg.so", "-o", "out"]);
    let text = d.readelf(&["-rW", "out"]);
    let dyn_part = &text[text.find("'.rela.dyn'").expect(&text)..];
    let dyn_part = &dyn_part[..dyn_part.find("'.rela.plt'").unwrap_or(dyn_part.len())];
    assert!(dyn_part.contains("R_X86_64_IRELATIV"), "{text}");
    let plt = &text[text.find("'.rela.plt'").expect(&text)..];
    assert!(!plt.contains("IRELATIV"), "{text}");
}

#[test]
fn lld_symtab_names_a_versioned_import_without_its_version() {
    let d = Dir::new("ver");
    std::fs::write(d.0.join("lib.ver"), "V1 { f; };\nV2 { f; } V1;\n").unwrap();
    d.assemble(
        "lib",
        &format!(".globl f_v1, f_v2\nf_v1: ret\nf_v2: ret\n.symver f_v1, f@V1\n.symver f_v2, f@@V2\n{STACK}"),
    );
    d.assemble("m", &format!(".globl _start\n.symver f_old, f@V1\n_start: call f_old@PLT\nret\n{STACK}"));
    d.link("lld", &["-shared", "--version-script=lib.ver", "lib.o", "-o", "libf.so", "-soname", "libf.so"]);
    d.link("lld", &["m.o", "libf.so", "-o", "out"]);
    let text = d.readelf(&["-sW", "out"]);
    let symtab = &text[text.find("'.symtab'").expect(&text)..];
    let names: Vec<&str> = symtab
        .lines()
        .filter(|line| line.split_whitespace().nth(6) == Some("UND"))
        .filter_map(|line| line.split_whitespace().nth(7))
        .collect();
    assert_eq!(names, ["f"], "{symtab}");
}

#[test]
fn defsym_keeps_an_unrelated_undefined_weak_dynamic_import() {
    let d = Dir::new("defsym");
    d.assemble("lib", &format!(".globl g\ng: ret\n{STACK}"));
    d.assemble("m", &format!(".globl _start\n.weak uw\n_start: ret\n.data\np: .quad uw\n{STACK}"));
    d.link("lld", &["-shared", "lib.o", "-o", "libg.so"]);
    for extra in [&[][..], &["--defsym=d=_start"][..]] {
        let mut args = vec!["-no-pie"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["m.o", "libg.so", "-o", "out"]);
        d.link("lld", &args);
        let text = d.readelf(&["--dyn-syms", "-W", "out"]);
        assert!(text.lines().any(|line| line.ends_with(" uw")), "{extra:?}: {text}");
    }
}

#[test]
fn static_executable_got_is_writable_relro() {
    let d = Dir::new("got");
    d.assemble("m", &format!(".globl _start\n.weak uw\n_start: movq uw@GOTPCREL(%rip), %rdi\nret\n{STACK}"));
    d.link("lld", &["-static", "m.o", "-o", "out"]);
    let text = d.readelf(&["-SlW", "out"]);
    let got = text.lines().find(|line| line.contains(" .got ")).expect(&text);
    assert!(got.contains(" WA "), "{got}");
    assert!(text.contains("GNU_RELRO"), "{text}");
}
