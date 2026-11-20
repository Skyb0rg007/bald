#![cfg(target_os = "linux")]
//! `.symtab` and section-header details GNU ld 2.44 and ld.lld 23 agree on,
//! or that each personality follows from its reference:
//! - an `.L` temporary in an SHF_MERGE input is dropped at every `-O` (lld);
//! - an `.eh_frame` label (crtend's `__FRAME_END__`) is listed, at the GNU
//!   terminator or at lld's section start;
//! - GNU drops a local in an output section it removed as empty
//!   (crtbegin's `__TMC_LIST__`); lld keeps it;
//! - GNU orders non-alloc sections by its script, orphans after `.comment`;
//! - GNU's x86-64 `.plt` and `.got` record their entry sizes.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::Command;

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("bald-symtab-details-{tag}-{}", std::process::id()));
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
        let out = Command::new(bald_executable())
            .current_dir(&self.0)
            .env("BALD_CACHE", "0")
            .arg(format!("--personality={personality}"))
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    fn readelf(&self, args: &[&str]) -> String {
        let out = Command::new("readelf").current_dir(&self.0).args(args).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    }
    /// `.symtab`'s (value, name) pairs of non-section symbols.
    fn symbols(&self, image: &str) -> Vec<(u64, String)> {
        let text = self.readelf(&["-sW", image]);
        let symtab = &text[text.find("'.symtab'").expect(&text)..];
        symtab
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let numbered = fields.first().is_some_and(|f| f.trim_end_matches(':').parse::<u32>().is_ok());
                (numbered && fields.len() == 8 && fields[3] != "SECTION" && fields[3] != "FILE")
                    .then(|| (u64::from_str_radix(fields[1], 16).unwrap(), fields[7].to_string()))
            })
            .collect()
    }
    /// Each section header's (name, address, size, entsize).
    fn sections(&self, image: &str) -> Vec<(String, u64, u64, u64)> {
        let hex = |field: &str| u64::from_str_radix(field, 16).unwrap();
        self.readelf(&["-SW", image])
            .lines()
            .filter_map(|line| {
                let line = line.trim_start().strip_prefix('[')?;
                let (index, rest) = line.split_once(']')?;
                if index.trim().parse::<u32>().ok()? == 0 {
                    return None;
                }
                let fields: Vec<&str> = rest.split_whitespace().collect();
                (fields.len() >= 6).then(|| (fields[0].to_string(), hex(fields[2]), hex(fields[4]), hex(fields[5])))
            })
            .collect()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const STACK: &str = ".section .note.GNU-stack,\"\",@progbits\n";

#[test]
fn lld_drops_merge_temporaries_at_o0() {
    let d = Dir::new("ltemp");
    d.assemble(
        "m",
        &format!(".globl _start\n_start: lea .Lstr(%rip), %rdi\nret\n.section .rodata.str1.1,\"aMS\",@progbits,1\n.Lstr: .asciz \"hi\"\n{STACK}"),
    );
    for level in ["-O0", "-O1"] {
        d.link("lld", &[level, "m.o", "-o", "out"]);
        let names: Vec<String> = d.symbols("out").into_iter().map(|(_, name)| name).collect();
        assert!(!names.contains(&".Lstr".to_string()), "{level}: {names:?}");
    }
}

#[test]
fn eh_frame_labels_and_removed_section_locals_follow_each_reference() {
    let d = Dir::new("eh");
    d.assemble(
        "a",
        &format!(
            ".globl _start\n.type _start,@function\n_start:\n.cfi_startproc\nret\n.cfi_endproc\n\
             .section .tm_clone_table,\"aw\",@progbits\nlocal_list:\n{STACK}"
        ),
    );
    // crtend's: a lone terminator labelled at the end of the input frames.
    d.assemble("e", &format!(".section .eh_frame,\"a\",@unwind\n__FRAME_END__: .long 0\n{STACK}"));
    for personality in ["gnu", "lld"] {
        d.link(personality, &["a.o", "e.o", "-o", "out"]);
        let symbols = d.symbols("out");
        let (_, eh, size, _) = d.sections("out").into_iter().find(|(name, ..)| name == ".eh_frame").unwrap();
        let frame_end = symbols.iter().find(|(_, name)| name == "__FRAME_END__").map(|(value, _)| *value);
        let expected = if personality == "gnu" { eh + size - 4 } else { eh };
        assert_eq!(frame_end, Some(expected), "{personality}: {symbols:?}");
        let listed = symbols.iter().any(|(_, name)| name == "local_list");
        assert_eq!(listed, personality == "lld", "{personality}: {symbols:?}");
    }
}

#[test]
fn gnu_orders_non_alloc_sections_by_its_script() {
    let d = Dir::new("nonalloc");
    d.assemble(
        "a",
        &format!(
            ".globl _start\n_start: ret\n.section .zzorphan,\"\"\n.byte 1\n.section .debug_info,\"\"\n.byte 2\n\
             .section .comment,\"MS\",@progbits,1\n.asciz \"x\"\n.section .aaorphan,\"\"\n.byte 3\n\
             .section .debug_abbrev,\"\"\n.byte 4\n{STACK}"
        ),
    );
    d.link("gnu", &["a.o", "-o", "out"]);
    let names: Vec<String> = d.sections("out").into_iter().map(|(name, ..)| name).collect();
    let start = names.iter().position(|name| name == ".comment").expect("comment");
    assert_eq!(names[start..start + 5], [".comment", ".zzorphan", ".aaorphan", ".debug_info", ".debug_abbrev"]);
}

#[test]
fn gnu_x86_64_plt_and_got_record_entry_sizes() {
    let d = Dir::new("entsize");
    d.assemble("lib", &format!(".globl f, v\nf: ret\n.data\nv: .quad 0\n{STACK}"));
    d.assemble("m", &format!(".globl _start\n_start: call f@PLT\nmovq v@GOTPCREL(%rip), %rax\nret\n{STACK}"));
    d.link("gnu", &["-shared", "lib.o", "-o", "libf.so"]);
    d.link("gnu", &["-pie", "-z", "lazy", "m.o", "./libf.so", "-o", "out"]);
    let sections = d.sections("out");
    let entsize = |wanted: &str| sections.iter().find(|(name, ..)| name == wanted).map(|(.., entsize)| *entsize);
    assert_eq!(entsize(".plt"), Some(16));
    assert_eq!(entsize(".got"), Some(8));
    assert_eq!(entsize(".got.plt"), Some(8));
    // lld records none.
    d.link("lld", &["-pie", "-z", "lazy", "m.o", "./libf.so", "-o", "out"]);
    let sections = d.sections("out");
    assert!(
        sections.iter().filter(|(name, ..)| name.starts_with(".plt") || name.starts_with(".got")).all(|s| s.3 == 0)
    );
}
