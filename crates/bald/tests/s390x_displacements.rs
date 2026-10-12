use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::{read_at_va, sym_addr};

struct Fixture(tempfile::TempDir);

impl Fixture {
    fn new() -> Option<Self> {
        let t = Self(tempfile::tempdir().unwrap());
        let source = t.0.path().join("probe.s");
        std::fs::write(&source, ".text\n lghi %r2,42\n").unwrap();
        if Command::new("clang")
            .args(["--target=s390x-linux-gnu", "-c"])
            .arg(source)
            .arg("-o")
            .arg(t.0.path().join("probe.o"))
            .output()
            .is_ok_and(|out| out.status.success())
        {
            Some(t)
        } else {
            eprintln!("skip: clang's s390x assembler unavailable");
            None
        }
    }

    fn compile(&self, source: &str) -> PathBuf {
        let file = self.0.path().join("input.s");
        let obj = file.with_extension("o");
        std::fs::write(&file, source).unwrap();
        let out = Command::new("clang")
            .args(["--target=s390x-linux-gnu", "-c"])
            .arg(file)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        obj
    }

    fn link(&self, object: &Path, flags: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "--threads=1", "-o"])
            .arg(self.image())
            .args(flags)
            .arg(object)
            .output()
            .unwrap()
    }

    fn image(&self) -> PathBuf {
        self.0.path().join("out.elf")
    }

    fn displacement(&self) -> i64 {
        let image = self.image();
        let bytes = read_at_va(&image, sym_addr(&image, "field") + 2, 4);
        assert_eq!(bytes[0] & 0xf0, 0xc0);
        assert_eq!(bytes[3], 0x04);
        let raw = ((bytes[0] as u32 & 15) << 8) | bytes[1] as u32 | ((bytes[2] as u32) << 12);
        ((raw as i32) << 12 >> 12) as i64
    }
}

fn source(rtype: &str, addend: i64) -> String {
    let target = if rtype == "R_390_20" { "" } else { "data" };
    let data = if rtype == "R_390_TLS_GOTIE20" {
        ".section .tdata,\"awT\",@progbits\n.type data,@tls_object\n"
    } else {
        ".data\n.type data,@object\n"
    };
    format!(
        ".text\n.globl _start\n_start: lghi %r2,42\nlghi %r1,1\nsvc 0\n\
         .globl field\nfield: .byte 0xe3,0x10,0xc0,0,0,0x04\n\
         .reloc field+2,{rtype},{target}{addend:+}\n\
         {data}.globl data\n.size data,8\ndata: .quad 42\n"
    )
}

#[test]
fn all_long_displacements_obey_signed_boundaries() {
    let Some(t) = Fixture::new() else { return };
    for rtype in [
        "R_390_20",
        "R_390_GOT20",
        "R_390_GOTPLT20",
        "R_390_TLS_GOTIE20",
    ] {
        for flags in [&[][..], &["-pie"][..]] {
            // GOT headers and slot order affect the effective displacement.
            // Measure the zero-addend slot before choosing boundary addends.
            let object = t.compile(&source(rtype, 0));
            let out = t.link(&object, flags);
            assert!(out.status.success(), "{rtype} {flags:?}: {out:?}");
            let base = t.displacement();
            for value in [-524289, -524288, -1, 0, 524287, 524288, 1048575] {
                let object = t.compile(&source(rtype, value - base));
                let out = t.link(&object, flags);
                if (-524288..=524287).contains(&value) {
                    assert!(out.status.success(), "{rtype} {value} {flags:?}: {out:?}");
                    assert_eq!(t.displacement(), value);
                } else {
                    assert!(!out.status.success(), "{rtype} accepted {value}");
                    let error = String::from_utf8_lossy(&out.stderr);
                    assert!(
                        error.contains(rtype) && error.contains("out of range"),
                        "{error}"
                    );
                    assert!(!error.contains("panicked"), "{error}");
                }
            }
        }
    }
}

#[test]
fn negative_absolute_and_got_displacements_execute() {
    let Some(t) = Fixture::new() else { return };
    if !Command::new("qemu-s390x-static")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        eprintln!("skip: qemu-s390x-static unavailable");
        return;
    }
    for (code, relocation) in [
        ("lghi %r3,84\nfield: lay %r2,0(%r3)\n", "R_390_20,-42"),
        (
            "larl %r12,_GLOBAL_OFFSET_TABLE_\nagfi %r12,524288\n\
             field: lg %r3,0(%r12)\nlg %r2,0(%r3)\n",
            "R_390_GOT20,data-524288",
        ),
    ] {
        let object = t.compile(&format!(
            ".text\n.globl _start\n_start:\n{code}\n\
             .reloc field+2,{relocation}\nlghi %r1,1\nsvc 0\n\
             .data\n.globl data\n.type data,@object\n.size data,8\ndata: .quad 42\n"
        ));
        let out = t.link(&object, &[]);
        assert!(out.status.success(), "{out:?}");
        let out = Command::new("qemu-s390x-static")
            .arg(t.image())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(42), "{out:?}");
    }
}
